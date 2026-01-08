package org.example;

import com.google.common.io.ByteArrayDataInput;
import com.google.common.io.ByteStreams;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;

public class Session {
    private final SelectionKey clientKey;
    private SelectionKey remoteKey;

    private final DnsClient dns;

    private SocketChannel client;
    private SocketChannel remote;

    private InetSocketAddress targetAddr;

    // pending for ATYP=0x03
    private String pendingHost;
    private int pendingPort;

    // control (SOCKS)
    private final ByteBuffer ctIn = ByteBuffer.allocate(512);
    private final ByteBuffer ctOut = ByteBuffer.allocate(64);

    // relay buffers (fixed-size)
    private final ByteBuffer c2r = ByteBuffer.allocate(64 * 1024);
    private final ByteBuffer r2c = ByteBuffer.allocate(64 * 1024);

    private boolean clientEof = false;
    private boolean remoteEof = false;

    private enum State { GREETING_READ, GREETING_WRITE, REQUEST_READ, DNS_WAIT, TARGET_CONNECT, REPLY_WRITE, RELAY, CLOSED }
    private State state = State.GREETING_READ;

    private boolean closeAfterCtrlWrite = false;

    public Session(SelectionKey clientKey, DnsClient dns) {
        this.clientKey = clientKey;
        this.dns = dns;
        this.client = (SocketChannel) clientKey.channel();
    }

    // ---------- events ----------

    public void onReadable(SelectionKey k) throws IOException {
        if (state == State.CLOSED) return;

        if (state == State.RELAY) {
            if (k == clientKey) readFromClient();
            else if (k == remoteKey) readFromRemote();
            tryCloseIfDone();
            return;
        }

        // handshake/DNS reads only from clientKey
        if (k != clientKey) return;

        if (state == State.GREETING_READ) {
            if (readGreeting() == -1) return;
            prepareGreetingReply();
            state = State.GREETING_WRITE;
            disable(clientKey, SelectionKey.OP_READ);
            enable(clientKey, SelectionKey.OP_WRITE);
            return;
        }

        if (state == State.REQUEST_READ) {
            int res = readRequestIPv4OrDomain();
            if (res == -1) return;
            if (state == State.DNS_WAIT) return; // waiting DNS
            startConnect();
        }
    }

    public void onWritable(SelectionKey k) throws IOException {
        if (state == State.CLOSED) return;

        if (state == State.RELAY) {
            if (k == clientKey) writeToClient();
            else if (k == remoteKey) writeToRemote();
            tryCloseIfDone();
            return;
        }

        if (k != clientKey) return;

        if (state == State.GREETING_WRITE || state == State.REPLY_WRITE) {
            client.write(ctOut);
            if (ctOut.hasRemaining()) {
                enable(clientKey, SelectionKey.OP_WRITE);
                return;
            }

            disable(clientKey, SelectionKey.OP_WRITE);

            if (closeAfterCtrlWrite) { close(); return; }

            if (state == State.GREETING_WRITE) {
                state = State.REQUEST_READ;
                enable(clientKey, SelectionKey.OP_READ);
                return;
            }

            // reply done -> relay
            state = State.RELAY;
            enable(clientKey, SelectionKey.OP_READ);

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
            prepareReplyFail();
            state = State.REPLY_WRITE;
            disable(clientKey, SelectionKey.OP_READ);
            enable(clientKey, SelectionKey.OP_WRITE);
            disable(k, SelectionKey.OP_CONNECT);
            closeAfterCtrlWrite = true;
            return;
        }

        disable(k, SelectionKey.OP_CONNECT);

        prepareReplySuccess();
        state = State.REPLY_WRITE;
        disable(clientKey, SelectionKey.OP_READ);
        enable(clientKey, SelectionKey.OP_WRITE);
    }

    // ---------- DNS callbacks (called from DnsClient) ----------

    public void onDnsResolved(InetAddress ip) throws IOException {
        if (state != State.DNS_WAIT) return;
        targetAddr = new InetSocketAddress(ip, pendingPort);
        pendingHost = null;
        startConnect();
    }

    public void onDnsFailed() throws IOException {
        if (state != State.DNS_WAIT) return;
        prepareReplyFail();
        state = State.REPLY_WRITE;
        disable(clientKey, SelectionKey.OP_READ);
        enable(clientKey, SelectionKey.OP_WRITE);
        closeAfterCtrlWrite = true;
    }

    // ---------- SOCKS parsing ----------

    private int readGreeting() throws IOException {
        int r = client.read(ctIn);
        if (r == -1) { close(); return -1; }

        ctIn.flip();
        if (ctIn.remaining() < 2) { ctIn.compact(); return -1; }

        ctIn.mark();
        int ver = ctIn.get() & 0xFF;
        int nMethods = ctIn.get() & 0xFF;

        if (ctIn.remaining() < nMethods) {
            ctIn.reset();
            ctIn.compact();
            return -1;
        }

        boolean hasNoAuth = false;
        for (int i = 0; i < nMethods; i++) {
            int m = ctIn.get() & 0xFF;
            if (m == 0x00) hasNoAuth = true;
        }
        ctIn.compact();

        if (ver != 0x05) { close(); return -1; }

        closeAfterCtrlWrite = !hasNoAuth;
        return 0;
    }

    private void prepareGreetingReply() {
        ctOut.clear();
        ctOut.put((byte) 0x05);
        ctOut.put((byte) (closeAfterCtrlWrite ? 0xFF : 0x00));
        ctOut.flip();
    }

    private int readRequestIPv4OrDomain() throws IOException {
        int r = client.read(ctIn);
        if (r == -1) { close(); return -1; }

        ctIn.flip();
        if (ctIn.remaining() < 4) { ctIn.compact(); return -1; }

        int basePos = ctIn.position();
        int atyp = ctIn.get(basePos + 3) & 0xFF;

        if (atyp == 0x01) {
            int need = 10;
            if (ctIn.remaining() < need) { ctIn.compact(); return -1; }

            byte[] frame = new byte[need];
            ctIn.get(frame);
            ctIn.compact();

            ByteArrayDataInput in = ByteStreams.newDataInput(frame);
            int ver = in.readUnsignedByte();
            int cmd = in.readUnsignedByte();
            int rsv = in.readUnsignedByte();
            int atyp2 = in.readUnsignedByte();

            if (ver != 0x05 || rsv != 0x00 || cmd != 0x01 || atyp2 != 0x01) {
                prepareReplyFail();
                state = State.REPLY_WRITE;
                disable(clientKey, SelectionKey.OP_READ);
                enable(clientKey, SelectionKey.OP_WRITE);
                closeAfterCtrlWrite = true;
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
            if (ctIn.remaining() < 5) { ctIn.compact(); return -1; }

            int len = ctIn.get(basePos + 4) & 0xFF;
            int need = 4 + 1 + len + 2;
            if (ctIn.remaining() < need) { ctIn.compact(); return -1; }

            byte[] frame = new byte[need];
            ctIn.get(frame);
            ctIn.compact();

            ByteArrayDataInput in = ByteStreams.newDataInput(frame);
            int ver = in.readUnsignedByte();
            int cmd = in.readUnsignedByte();
            int rsv = in.readUnsignedByte();
            int atyp2 = in.readUnsignedByte();
            int dlen = in.readUnsignedByte();

            if (ver != 0x05 || rsv != 0x00 || cmd != 0x01 || atyp2 != 0x03 || dlen != len) {
                prepareReplyFail();
                state = State.REPLY_WRITE;
                disable(clientKey, SelectionKey.OP_READ);
                enable(clientKey, SelectionKey.OP_WRITE);
                closeAfterCtrlWrite = true;
                return 0;
            }

            byte[] dom = new byte[len];
            in.readFully(dom);
            int port = in.readUnsignedShort();

            pendingHost = new String(dom, StandardCharsets.US_ASCII);
            pendingPort = port;

            state = State.DNS_WAIT;
            disable(clientKey, SelectionKey.OP_READ);
            disable(clientKey, SelectionKey.OP_WRITE);

            dns.queryA(pendingHost, this);
            return 0;
        }

        ctIn.compact();
        prepareReplyFail();
        state = State.REPLY_WRITE;
        disable(clientKey, SelectionKey.OP_READ);
        enable(clientKey, SelectionKey.OP_WRITE);
        closeAfterCtrlWrite = true;
        return 0;
    }

    private void startConnect() throws IOException {
        remote = SocketChannel.open();
        remote.configureBlocking(false);

        boolean connected;
        try {
            connected = remote.connect(targetAddr);
        } catch (Exception e) {
            prepareReplyFail();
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

    private void prepareReplySuccess() {
        ctOut.clear();
        ctOut.put((byte) 0x05);
        ctOut.put((byte) 0x00);
        ctOut.put((byte) 0x00);
        ctOut.put((byte) 0x01);
        ctOut.putInt(0);
        ctOut.putShort((short) 0);
        ctOut.flip();
        closeAfterCtrlWrite = false;
    }

    private void prepareReplyFail() {
        ctOut.clear();
        ctOut.put((byte) 0x05);
        ctOut.put((byte) 0x01);
        ctOut.put((byte) 0x00);
        ctOut.put((byte) 0x01);
        ctOut.putInt(0);
        ctOut.putShort((short) 0);
        ctOut.flip();
    }

    // ---------- RELAY ----------

    private void readFromClient() throws IOException {
        if (clientEof) return;
        int n = client.read(c2r);
        if (n == -1) {
            clientEof = true;
            disable(clientKey, SelectionKey.OP_READ);
            return;
        }
        if (n > 0) enable(remoteKey, SelectionKey.OP_WRITE);
        if (!c2r.hasRemaining()) disable(clientKey, SelectionKey.OP_READ);
    }

    private void writeToRemote() throws IOException {
        c2r.flip();
        remote.write(c2r);
        c2r.compact();

        if (c2r.position() == 0) disable(remoteKey, SelectionKey.OP_WRITE);
        if (c2r.hasRemaining() && !clientEof) enable(clientKey, SelectionKey.OP_READ);
    }

    private void readFromRemote() throws IOException {
        if (remoteEof) return;
        int n = remote.read(r2c);
        if (n == -1) {
            remoteEof = true;
            disable(remoteKey, SelectionKey.OP_READ);
            return;
        }
        if (n > 0) enable(clientKey, SelectionKey.OP_WRITE);
        if (!r2c.hasRemaining()) disable(remoteKey, SelectionKey.OP_READ);
    }

    private void writeToClient() throws IOException {
        r2c.flip();
        client.write(r2c);
        r2c.compact();

        if (r2c.position() == 0) disable(clientKey, SelectionKey.OP_WRITE);
        if (r2c.hasRemaining() && !remoteEof) enable(remoteKey, SelectionKey.OP_READ);
    }

    private void tryCloseIfDone() throws IOException {
        if (state != State.RELAY) return;
        if (clientEof && remoteEof && c2r.position() == 0 && r2c.position() == 0) close();
    }

    private void close() throws IOException {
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
