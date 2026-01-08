package org.example;

import com.google.common.io.ByteArrayDataInput;
import com.google.common.io.ByteStreams;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.*;

public class Session {
    private static final int NOT_ENOUGH = -1;
    private static final int OK = 0;

    private final SelectionKey clientKey;
    private SelectionKey remoteKey;

    private SocketChannel client;
    private SocketChannel remote;

    private InetSocketAddress targetAddr;

    // control (SOCKS)
    private final ByteBuffer ctIn = ByteBuffer.allocate(512);
    private final ByteBuffer ctOut = ByteBuffer.allocate(64);

    // relay
    private final ByteBuffer c2r = ByteBuffer.allocate(64 * 1024); // client -> remote
    private final ByteBuffer r2c = ByteBuffer.allocate(64 * 1024); // remote -> client
    private boolean clientEof = false;
    private boolean remoteEof = false;

    private enum State { GREETING_READ, GREETING_WRITE, REQUEST_READ, TARGET_CONNECT, REPLY_WRITE, RELAY, CLOSED }
    private State state = State.GREETING_READ;

    private boolean closeAfterCtrlWrite = false;

    public Session(SelectionKey clientKey) {
        this.clientKey = clientKey;
        this.client = (SocketChannel) clientKey.channel();
    }

    // ---------- event entry points ----------

    public void onReadable(SelectionKey k) throws IOException {
        if (state == State.CLOSED) return;

        if (state == State.RELAY) {
            if (k == clientKey) {
                readFromClient();
            } else if (k == remoteKey) {
                readFromRemote();
            }
            tryCloseIfDone();
            return;
        }

        // handshake reads only from client
        if (k != clientKey) return;

        if (state == State.GREETING_READ) {
            if (readGreeting() == NOT_ENOUGH) return;
            prepareGreetingReply();
            state = State.GREETING_WRITE;
            disable(clientKey, SelectionKey.OP_READ);
            enable(clientKey, SelectionKey.OP_WRITE);
            return;
        }

        if (state == State.REQUEST_READ) {
            if (readRequestIPv4Only() == NOT_ENOUGH) return;

            // start non-blocking connect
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
    }

    public void onWritable(SelectionKey k) throws IOException {
        if (state == State.CLOSED) return;

        if (state == State.RELAY) {
            if (k == clientKey) {
                writeToClient();
            } else if (k == remoteKey) {
                writeToRemote();
            }
            tryCloseIfDone();
            return;
        }

        // handshake writes only to client
        if (k != clientKey) return;

        if (state == State.GREETING_WRITE || state == State.REPLY_WRITE) {
            client.write(ctOut);
            if (ctOut.hasRemaining()) {
                enable(clientKey, SelectionKey.OP_WRITE);
                return;
            }

            // ctrl message done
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

            // reply write finished -> start relay
            state = State.RELAY;
            enable(clientKey, SelectionKey.OP_READ);

            // remote may be immediately readable/writable later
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
            return;
        }

        disable(k, SelectionKey.OP_CONNECT);
        prepareReplySuccess();
        state = State.REPLY_WRITE;

        disable(clientKey, SelectionKey.OP_READ);
        enable(clientKey, SelectionKey.OP_WRITE);
    }

    // ---------- SOCKS parsing / building ----------

    private int readGreeting() throws IOException {
        int r = client.read(ctIn);
        if (r == -1) { close(); return NOT_ENOUGH; }

        ctIn.flip();
        if (ctIn.remaining() < 2) {
            ctIn.compact();
            return NOT_ENOUGH;
        }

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

        if (ver != 0x05) {
            close();
            return NOT_ENOUGH;
        }

        closeAfterCtrlWrite = !hasNoAuth;
        return OK;
    }

    private void prepareGreetingReply() {
        ctOut.clear();
        ctOut.put((byte) 0x05);
        ctOut.put((byte) (closeAfterCtrlWrite ? 0xFF : 0x00));
        ctOut.flip();
    }

    private int readRequestIPv4Only() throws IOException {
        int r = client.read(ctIn);
        if (r == -1) { close(); return NOT_ENOUGH; }

        ctIn.flip();
        if (ctIn.remaining() < 4) {
            ctIn.compact();
            return NOT_ENOUGH;
        }

        int basePos = ctIn.position();
        int atyp = ctIn.get(basePos + 3) & 0xFF;

        // only IPv4 for now; domain will be via UDP DNS later
        if (atyp != 0x01) {
            ctIn.compact();
            prepareReplyFail();
            state = State.REPLY_WRITE;
            disable(clientKey, SelectionKey.OP_READ);
            enable(clientKey, SelectionKey.OP_WRITE);
            return OK;
        }

        int need = 10; // IPv4 CONNECT request
        if (ctIn.remaining() < need) {
            ctIn.compact();
            return NOT_ENOUGH;
        }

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
            return OK;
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
        return OK;
    }

    private void prepareReplySuccess() {
        ctOut.clear();
        ctOut.put((byte) 0x05); // VER
        ctOut.put((byte) 0x00); // REP success
        ctOut.put((byte) 0x00); // RSV
        ctOut.put((byte) 0x01); // ATYP ipv4
        ctOut.putInt(0);        // BND.ADDR
        ctOut.putShort((short) 0); // BND.PORT
        ctOut.flip();
        closeAfterCtrlWrite = false;
    }

    private void prepareReplyFail() {
        ctOut.clear();
        ctOut.put((byte) 0x05); // VER
        ctOut.put((byte) 0x01); // REP general failure
        ctOut.put((byte) 0x00); // RSV
        ctOut.put((byte) 0x01); // ATYP ipv4
        ctOut.putInt(0);
        ctOut.putShort((short) 0);
        ctOut.flip();
        closeAfterCtrlWrite = true;
    }

    // ---------- RELAY core ----------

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
        if (remote == null) return;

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
        if (clientEof && remoteEof && c2r.position() == 0 && r2c.position() == 0) {
            close();
        }
    }

    private void close() throws IOException {
        state = State.CLOSED;
        try { if (clientKey != null) clientKey.cancel(); } catch (Exception ignored) {}
        try { if (remoteKey != null) remoteKey.cancel(); } catch (Exception ignored) {}
        try { if (client != null) client.close(); } catch (Exception ignored) {}
        try { if (remote != null) remote.close(); } catch (Exception ignored) {}
    }

    // ---------- ops helpers ----------

    private static void enable(SelectionKey k, int op) {
        if (k == null || !k.isValid()) return;
        k.interestOps(k.interestOps() | op);
    }

    private static void disable(SelectionKey k, int op) {
        if (k == null || !k.isValid()) return;
        k.interestOps(k.interestOps() & ~op);
    }
}
