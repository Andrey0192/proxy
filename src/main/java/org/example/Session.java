package org.example;

import com.google.common.io.ByteArrayDataInput;
import com.google.common.io.ByteStreams;

import java.io.IOException;
import java.net.*;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;

public class Session {
    // SOCKS REP codes
    private static final byte REP_SUCCESS = 0x00;
    private static final byte REP_GENERAL_FAILURE = 0x01;
    private static final byte REP_NETWORK_UNREACHABLE = 0x03;
    private static final byte REP_HOST_UNREACHABLE = 0x04;
    private static final byte REP_CONNECTION_REFUSED = 0x05;
    private static final byte REP_TTL_EXPIRED = 0x06;
    private static final byte REP_COMMAND_NOT_SUPPORTED = 0x07;
    private static final byte REP_ADDR_TYPE_NOT_SUPPORTED = 0x08;

    private static final int NOT_ENOUGH = -1;

    private final SelectionKey clientKey;
    private SelectionKey remoteKey;

    private final DnsClient dns;

    private SocketChannel client;
    private SocketChannel remote;

    private InetSocketAddress targetAddr;

    // pending domain
    private String pendingHost;
    private int pendingPort;
    private int cnameRedirects = 0;
    private static final int MAX_CNAME_REDIRECTS = 3;

    // control
    private final ByteBuffer ctIn = ByteBuffer.allocate(1024);
    private final ByteBuffer ctOut = ByteBuffer.allocate(64);

    // relay buffers
    private final ByteBuffer c2r = ByteBuffer.allocate(64 * 1024);
    private final ByteBuffer r2c = ByteBuffer.allocate(64 * 1024);

    private boolean clientReadEof = false;
    private boolean remoteReadEof = false;

    private boolean clientOutShutdown = false;
    private boolean remoteOutShutdown = false;

    private enum State { GREETING_READ, GREETING_WRITE, REQUEST_READ, DNS_WAIT, TARGET_CONNECT, REPLY_WRITE, RELAY, CLOSED }
    private State state = State.GREETING_READ;

    // if client doesn't offer NO_AUTH -> reply 0xFF and close after write
    private boolean closeAfterCtrlWrite = false;

    public Session(SelectionKey clientKey, DnsClient dns) {
        this.clientKey = clientKey;
        this.dns = dns;
        this.client = (SocketChannel) clientKey.channel();
    }

    // -------- events --------

    public void onReadable(SelectionKey k) throws IOException {
        if (state == State.CLOSED) return;

        if (state == State.RELAY) {
            if (k == clientKey) readFromClient();
            else if (k == remoteKey) readFromRemote();
            tryShutdownHalfClose();
            tryCloseIfDone();
            return;
        }

        if (k != clientKey) return; // handshake/DNS reads only from client

        if (state == State.GREETING_READ) {
            if (readGreeting() == NOT_ENOUGH) return;

            prepareGreetingReply();
            state = State.GREETING_WRITE;
            disable(clientKey, SelectionKey.OP_READ);
            enable(clientKey, SelectionKey.OP_WRITE);
            return;
        }

        if (state == State.REQUEST_READ) {
            int res = readRequestIPv4OrDomain();
            if (res == NOT_ENOUGH) return;
            if (state == State.DNS_WAIT) return;

            startConnect();
        }
    }

    public void onWritable(SelectionKey k) throws IOException {
        if (state == State.CLOSED) return;

        if (state == State.RELAY) {
            if (k == clientKey) writeToClient();
            else if (k == remoteKey) writeToRemote();
            tryShutdownHalfClose();
            tryCloseIfDone();
            return;
        }

        if (k != clientKey) return;

        if (state == State.GREETING_WRITE || state == State.REPLY_WRITE) {
            try {
                client.write(ctOut);
            } catch (IOException e) {
                close();
                return;
            }

            if (ctOut.hasRemaining()) {
                enable(clientKey, SelectionKey.OP_WRITE);
                return;
            }

            disable(clientKey, SelectionKey.OP_WRITE);

            if (closeAfterCtrlWrite) {
                close();
                return;
            }

            if (state == State.GREETING_WRITE) {
                state = State.REQUEST_READ;
                enable(clientKey, SelectionKey.OP_READ);
                return;
            }

            // reply done -> RELAY
            state = State.RELAY;

            // включаем чтение клиента всегда
            enable(clientKey, SelectionKey.OP_READ);

            // remoteKey: либо уже есть (OP_CONNECT), либо нужно зарегистрировать
            if (remoteKey == null) {
                remoteKey = remote.register(clientKey.selector(), SelectionKey.OP_READ);
                remoteKey.attach(this);
            } else {
                enable(remoteKey, SelectionKey.OP_READ);
            }
        }
    }

    public void onConnectable(SelectionKey k) throws IOException {
        if (state != State.TARGET_CONNECT) return;
        if (k != remoteKey) return;

        try {
            ((SocketChannel) k.channel()).finishConnect();
        } catch (IOException e) {
            disable(k, SelectionKey.OP_CONNECT);
            prepareReplyFail(mapConnectExceptionToRep(e));
            state = State.REPLY_WRITE;
            disable(clientKey, SelectionKey.OP_READ);
            enable(clientKey, SelectionKey.OP_WRITE);
            closeAfterCtrlWrite = true;
            return;
        }

        disable(k, SelectionKey.OP_CONNECT);

        prepareReplySuccess();
        state = State.REPLY_WRITE;
        disable(clientKey, SelectionKey.OP_READ);
        enable(clientKey, SelectionKey.OP_WRITE);
    }

    // -------- DNS callbacks (called by DnsClient) --------

    public void onDnsResolved(InetAddress ip) throws IOException {
        if (state != State.DNS_WAIT) return;
        targetAddr = new InetSocketAddress(ip, pendingPort);
        pendingHost = null;
        cnameRedirects = 0;
        startConnect();
    }

    public void onDnsCname(String newHost) throws IOException {
        if (state != State.DNS_WAIT) return;
        if (cnameRedirects >= MAX_CNAME_REDIRECTS) {
            onDnsFailed();
            return;
        }
        cnameRedirects++;
        pendingHost = newHost;
        dns.queryA(pendingHost, this);
    }

    public void onDnsFailed() throws IOException {
        if (state != State.DNS_WAIT) return;
        prepareReplyFail(REP_HOST_UNREACHABLE);
        state = State.REPLY_WRITE;
        disable(clientKey, SelectionKey.OP_READ);
        enable(clientKey, SelectionKey.OP_WRITE);
        closeAfterCtrlWrite = true;
    }

    public void onDnsTimeout() throws IOException {
        // таймаут может прийти когда сессия уже не ждёт DNS
        if (state != State.DNS_WAIT) return;
        prepareReplyFail(REP_HOST_UNREACHABLE);
        state = State.REPLY_WRITE;
        disable(clientKey, SelectionKey.OP_READ);
        enable(clientKey, SelectionKey.OP_WRITE);
        closeAfterCtrlWrite = true;
    }

    // -------- SOCKS parsing --------

    private int readGreeting() throws IOException {
        int r;
        try {
            r = client.read(ctIn);
        } catch (IOException e) {
            close();
            return NOT_ENOUGH;
        }
        if (r == -1) { close(); return NOT_ENOUGH; }

        ctIn.flip();
        if (ctIn.remaining() < 2) { ctIn.compact(); return NOT_ENOUGH; }

        ctIn.mark();
        int ver = ctIn.get() & 0xFF;
        int nMethods = ctIn.get() & 0xFF;

        if (ctIn.remaining() < nMethods) {
            ctIn.reset();
            ctIn.compact();
            return NOT_ENOUGH;
        }

        boolean hasNoAuth = false;
        for (int i = 0; i < nMethods; i++) {
            int m = ctIn.get() & 0xFF;
            if (m == 0x00) hasNoAuth = true;
        }
        ctIn.compact();

        if (ver != 0x05) { close(); return NOT_ENOUGH; }

        closeAfterCtrlWrite = !hasNoAuth;
        return 0;
    }

    private void prepareGreetingReply() {
        ctOut.clear();
        ctOut.put((byte) 0x05);
        ctOut.put((byte) (closeAfterCtrlWrite ? 0xFF : 0x00));
        ctOut.flip();
    }

    // returns: -1 not enough, 0 ok
    private int readRequestIPv4OrDomain() throws IOException {
        int r;
        try {
            r = client.read(ctIn);
        } catch (IOException e) {
            close();
            return NOT_ENOUGH;
        }
        if (r == -1) { close(); return NOT_ENOUGH; }

        ctIn.flip();
        if (ctIn.remaining() < 4) { ctIn.compact(); return NOT_ENOUGH; }

        int basePos = ctIn.position();
        int atyp = ctIn.get(basePos + 3) & 0xFF;

        if (atyp == 0x01) {
            int need = 10;
            if (ctIn.remaining() < need) { ctIn.compact(); return NOT_ENOUGH; }

            byte[] frame = new byte[need];
            ctIn.get(frame);
            ctIn.compact();

            ByteArrayDataInput in = ByteStreams.newDataInput(frame);
            int ver = in.readUnsignedByte();
            int cmd = in.readUnsignedByte();
            int rsv = in.readUnsignedByte();
            int atyp2 = in.readUnsignedByte();

            if (ver != 0x05 || rsv != 0x00) {
                failAndClose(REP_GENERAL_FAILURE);
                return 0;
            }
            if (cmd != 0x01) { // only CONNECT
                failAndClose(REP_COMMAND_NOT_SUPPORTED);
                return 0;
            }
            if (atyp2 != 0x01) {
                failAndClose(REP_ADDR_TYPE_NOT_SUPPORTED);
                return 0;
            }

            byte[] ip = new byte[4];
            in.readFully(ip);
            int port = in.readUnsignedShort();

            String host =
                    (ip[0] & 0xFF) + "." +
                            (ip[1] & 0xFF) + "." +
                            (ip[2] & 0xFF) + "." +
                            (ip[3] & 0xFF);

            targetAddr = new InetSocketAddress(host, port);
            return 0;
        }

        if (atyp == 0x03) {
            if (ctIn.remaining() < 5) { ctIn.compact(); return NOT_ENOUGH; }

            int len = ctIn.get(basePos + 4) & 0xFF;
            int need = 4 + 1 + len + 2;
            if (ctIn.remaining() < need) { ctIn.compact(); return NOT_ENOUGH; }

            byte[] frame = new byte[need];
            ctIn.get(frame);
            ctIn.compact();

            ByteArrayDataInput in = ByteStreams.newDataInput(frame);
            int ver = in.readUnsignedByte();
            int cmd = in.readUnsignedByte();
            int rsv = in.readUnsignedByte();
            int atyp2 = in.readUnsignedByte();
            int dlen = in.readUnsignedByte();

            if (ver != 0x05 || rsv != 0x00) {
                failAndClose(REP_GENERAL_FAILURE);
                return 0;
            }
            if (cmd != 0x01) {
                failAndClose(REP_COMMAND_NOT_SUPPORTED);
                return 0;
            }
            if (atyp2 != 0x03 || dlen != len) {
                failAndClose(REP_ADDR_TYPE_NOT_SUPPORTED);
                return 0;
            }

            byte[] dom = new byte[len];
            in.readFully(dom);
            int port = in.readUnsignedShort();

            pendingHost = new String(dom, StandardCharsets.US_ASCII);
            pendingPort = port;
            cnameRedirects = 0;

            state = State.DNS_WAIT;

            // не слушаем клиента пока DNS не ответит (без busy loop)
            disable(clientKey, SelectionKey.OP_READ);
            disable(clientKey, SelectionKey.OP_WRITE);

            try {
                dns.queryA(pendingHost, this);
            } catch (IOException e) {
                // DNS send failed
                prepareReplyFail(REP_HOST_UNREACHABLE);
                state = State.REPLY_WRITE;
                enable(clientKey, SelectionKey.OP_WRITE);
                closeAfterCtrlWrite = true;
            }
            return 0;
        }

        ctIn.compact();
        failAndClose(REP_ADDR_TYPE_NOT_SUPPORTED);
        return 0;
    }

    private void startConnect() throws IOException {
        remote = SocketChannel.open();
        remote.configureBlocking(false);

        boolean connected;
        try {
            connected = remote.connect(targetAddr);
        } catch (IOException e) {
            prepareReplyFail(mapConnectExceptionToRep(e));
            state = State.REPLY_WRITE;
            disable(clientKey, SelectionKey.OP_READ);
            enable(clientKey, SelectionKey.OP_WRITE);
            closeAfterCtrlWrite = true;
            return;
        }

        if (connected) {
            prepareReplySuccess();
            state = State.REPLY_WRITE;
            disable(clientKey, SelectionKey.OP_READ);
            enable(clientKey, SelectionKey.OP_WRITE);
        } else {
            remoteKey = remote.register(clientKey.selector(), SelectionKey.OP_CONNECT);
            remoteKey.attach(this);
            state = State.TARGET_CONNECT;
        }
    }

    private void failAndClose(byte rep) {
        prepareReplyFail(rep);
        state = State.REPLY_WRITE;
        disable(clientKey, SelectionKey.OP_READ);
        enable(clientKey, SelectionKey.OP_WRITE);
        closeAfterCtrlWrite = true;
    }

    private void prepareReplySuccess() {
        // BND.ADDR/BND.PORT: лучше вернуть локальный адрес сокета remote, если есть
        InetSocketAddress bnd = null;
        try {
            if (remote != null && remote.isConnected()) {
                SocketAddress sa = remote.getLocalAddress();
                if (sa instanceof InetSocketAddress isa) bnd = isa;
            }
        } catch (IOException ignored) {}

        ctOut.clear();
        ctOut.put((byte) 0x05);        // VER
        ctOut.put(REP_SUCCESS);        // REP
        ctOut.put((byte) 0x00);        // RSV
        ctOut.put((byte) 0x01);        // ATYP ipv4

        if (bnd != null && bnd.getAddress() != null) {
            byte[] a = bnd.getAddress().getAddress();
            ctOut.put(a, 0, 4);
            ctOut.putShort((short) (bnd.getPort() & 0xFFFF));
        } else {
            ctOut.putInt(0);
            ctOut.putShort((short) 0);
        }

        ctOut.flip();
        closeAfterCtrlWrite = false;
    }

    private void prepareReplyFail(byte rep) {
        ctOut.clear();
        ctOut.put((byte) 0x05);
        ctOut.put(rep);
        ctOut.put((byte) 0x00);
        ctOut.put((byte) 0x01);
        ctOut.putInt(0);
        ctOut.putShort((short) 0);
        ctOut.flip();
    }

    private static byte mapConnectExceptionToRep(IOException e) {
        if (e instanceof ConnectException) return REP_CONNECTION_REFUSED;
        if (e instanceof NoRouteToHostException) return REP_NETWORK_UNREACHABLE;
        if (e instanceof SocketTimeoutException) return REP_TTL_EXPIRED;
        // Windows reset/прочее
        return REP_GENERAL_FAILURE;
    }

    // -------- RELAY (with half-close + IOE handling) --------

    private void readFromClient() throws IOException {
        if (clientReadEof) return;

        try {
            int n = client.read(c2r);
            if (n == -1) {
                clientReadEof = true;
                disable(clientKey, SelectionKey.OP_READ);
                return;
            }
            if (n > 0) enable(remoteKey, SelectionKey.OP_WRITE);
            if (!c2r.hasRemaining()) disable(clientKey, SelectionKey.OP_READ);
        } catch (IOException e) {
            // client reset
            clientReadEof = true;
            disable(clientKey, SelectionKey.OP_READ);
        }
    }

    private void writeToRemote() throws IOException {
        if (remote == null) return;

        try {
            c2r.flip();
            int wrote = remote.write(c2r);
            c2r.compact();

            if (c2r.position() == 0) disable(remoteKey, SelectionKey.OP_WRITE);
            if (c2r.hasRemaining() && !clientReadEof) enable(clientKey, SelectionKey.OP_READ);

            // если клиент уже закрыл чтение (EOF) и буфер пуст — можно shutdownOutput на remote
            if (clientReadEof && c2r.position() == 0) tryShutdownRemoteOutput();
        } catch (IOException e) {
            // remote broken
            remoteReadEof = true;
            disable(remoteKey, SelectionKey.OP_READ);
            disable(remoteKey, SelectionKey.OP_WRITE);
        }
    }

    private void readFromRemote() throws IOException {
        if (remoteReadEof) return;

        try {
            int n = remote.read(r2c);
            if (n == -1) {
                remoteReadEof = true;
                disable(remoteKey, SelectionKey.OP_READ);
                return;
            }
            if (n > 0) enable(clientKey, SelectionKey.OP_WRITE);
            if (!r2c.hasRemaining()) disable(remoteKey, SelectionKey.OP_READ);
        } catch (IOException e) {
            remoteReadEof = true;
            disable(remoteKey, SelectionKey.OP_READ);
        }
    }

    private void writeToClient() throws IOException {
        try {
            r2c.flip();
            client.write(r2c);
            r2c.compact();

            if (r2c.position() == 0) disable(clientKey, SelectionKey.OP_WRITE);
            if (r2c.hasRemaining() && !remoteReadEof) enable(remoteKey, SelectionKey.OP_READ);

            // если remote уже EOF и буфер пуст — shutdownOutput на клиент
            if (remoteReadEof && r2c.position() == 0) tryShutdownClientOutput();
        } catch (IOException e) {
            clientReadEof = true;
            disable(clientKey, SelectionKey.OP_READ);
            disable(clientKey, SelectionKey.OP_WRITE);
        }
    }

    private void tryShutdownHalfClose() {
        // вызывается часто, но реальные shutdown делаем один раз
        if (clientReadEof && c2r.position() == 0) tryShutdownRemoteOutput();
        if (remoteReadEof && r2c.position() == 0) tryShutdownClientOutput();
    }

    private void tryShutdownRemoteOutput() {
        if (remoteOutShutdown) return;
        if (remote == null) return;
        try {
            remote.shutdownOutput();
        } catch (IOException ignored) {}
        remoteOutShutdown = true;
    }

    private void tryShutdownClientOutput() {
        if (clientOutShutdown) return;
        try {
            client.shutdownOutput();
        } catch (IOException ignored) {}
        clientOutShutdown = true;
    }

    private void tryCloseIfDone() throws IOException {
        if (state != State.RELAY) return;

        boolean buffersEmpty = (c2r.position() == 0 && r2c.position() == 0);
        boolean bothReadClosed = clientReadEof && remoteReadEof;

        // Закрываем только когда:
        // - обе стороны больше не дают входящие данные
        // - и нечего дописывать
        if (bothReadClosed && buffersEmpty) {
            close();
        }
    }

    private void close() throws IOException {
        if (state == State.CLOSED) return;
        state = State.CLOSED;

        try { clientKey.cancel(); } catch (Exception ignored) {}
        try { if (remoteKey != null) remoteKey.cancel(); } catch (Exception ignored) {}

        try { if (client != null) client.close(); } catch (Exception ignored) {}
        try { if (remote != null) remote.close(); } catch (Exception ignored) {}
    }

    private static void enable(SelectionKey k, int op) {
        if (k == null || !k.isValid()) return;
        k.interestOps(k.interestOps() | op);
    }

    private static void disable(SelectionKey k, int op) {
        if (k == null || !k.isValid()) return;
        k.interestOps(k.interestOps() & ~op);
    }
}
