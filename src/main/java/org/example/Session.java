package org.example;

import com.google.common.io.ByteArrayDataInput;
import com.google.common.io.ByteStreams;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.*;

public class Session {
    private final SelectionKey clientKey;
    private  SelectionKey remoteKey;

    public  ByteBuffer buffer = ByteBuffer.allocate(256);
    private final Integer notEnoughData = -2;
    private final Integer OK = 1;

    public  ByteBuffer c2r = ByteBuffer.allocate(1024);
    public  ByteBuffer r2c = ByteBuffer.allocate(1024);


    private enum State { GREETING_READ, GREETING_WRITE, REQUEST_READ, TARGET_CONNECT,REPLY_WRITE,RELAY,CLOSED;}

    private State state = State.GREETING_READ;
    public  ByteBuffer ctIn = ByteBuffer.allocate(128);
    public  ByteBuffer ctOut = ByteBuffer.allocate(128);
    public SocketChannel remoteChannel;
    public InetSocketAddress address;
    public SocketChannel clientChannel;

    public Session(SelectionKey clientKey) {
        this.clientKey = clientKey;
    }
    /**
     * @throws IOException
     *
     *  если сервер готов читать канал от клиента значит клиент хочет что то отправить на сервер через проксю
     */
    public void onRead() throws IOException {
        clientChannel = (SocketChannel) clientKey.channel();

        if(state == State.GREETING_READ){
            if (readPacketGreating() == notEnoughData) {
                return;
            }
            preparePacketGreetingWrite();
            state = State.GREETING_WRITE;
        }
        if (state == State.REQUEST_READ ) {
            if ( readPacketRequest()  == notEnoughData) {
                return;
            }

            // он можетлибо почти сразу завершится либо неть это надо выполнять толькло в случае когда не сразу завершился
            if (beginConnect(address)){
                //nothing
                preparePacketReplayWrite();
                enable(this.clientKey, SelectionKey.OP_WRITE);
                disable(this.clientKey, SelectionKey.OP_READ);
                state = State.REPLY_WRITE;
            } else {
                //если он уже все то нам не надо его регистрировать в селекторе
                SelectionKey targetKey = remoteChannel.register(clientKey.selector(), SelectionKey.OP_CONNECT);
                targetKey.attach(this);
                state = State.TARGET_CONNECT;
            }
        }
        if (state == State.RELAY) {
            readPacketRelay();
        }
    }

    public void onWrite() throws IOException {

        if(state == State.GREETING_WRITE){
            writeAndSetKeyMode();
            state = State.REQUEST_READ;
        }
        if (state == State.REPLY_WRITE) {
            SocketChannel client = (SocketChannel) clientKey.channel();

            int r = client.write(ctOut);
            if (r == -1) {
                client.close();
                System.out.println("Not accepting clientChannel messages anymore");
            }

            enable(remoteKey , SelectionKey.OP_READ);
            state = State.RELAY;
        }
        if (state == State.RELAY) {
            writePacketRelay();
        }
    }
    public void onConnectable(SelectionKey remoteKey) throws IOException {
        SocketChannel remote = (SocketChannel) remoteKey.channel();
        remote.finishConnect();
        disable(remoteKey , SelectionKey.OP_CONNECT);


        preparePacketReplayWrite();
        state = State.REPLY_WRITE;

        enable(this.clientKey, SelectionKey.OP_WRITE);
        disable(this.clientKey, SelectionKey.OP_READ);
    }

    private void readPacketRelay() {
    }
    private void writePacketRelay() {


    }
    public int readPacketGreating() throws IOException {
/*
      +----+----------+----------+
      |VER | NMETHODS | METHODS  |
      +----+----------+----------+
      | 1  |    1     | 1 to 255 |
      +----+----------+----------+
*/
        int need = 3;

        int r = clientChannel.read(ctIn);
        ctIn.flip();
        if (r == -1) {
            clientChannel.close();
            System.out.println("Not accepting clientChannel messages anymore");
        }

        if (ctIn.remaining() < need){
            ctIn.compact();
            return notEnoughData;
        }
        ctIn.compact();

//        byte[] frame = new byte[need];
//        ctIn.get(frame);

        return OK;
    }
    public void  preparePacketGreetingWrite() throws IOException {
/*
      +----+--------+
      | VER | METHOD |
      +-----+--------+
      |  1  |   1    |
      +-----+--------+
*/
        ctOut.clear();
        ctOut.put((byte) 0x05);
        ctOut.put((byte) 0x00);
        ctOut.flip();

        disable(this.clientKey, SelectionKey.OP_READ);
        enable(this.clientKey, SelectionKey.OP_WRITE);

    }
    public int readPacketRequest() throws IOException {
/*
        +----+-----+-------+------+----------+----------+
        |VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |
        +----+-----+-------+------+----------+----------+
        | 1  |  1  | X'00' |  1   | Variable |    2     |
        +----+-----+-------+------+----------+----------+
*/
        int r = clientChannel.read(ctIn);
        ctIn.flip();
        int need = 4;
        if (r == -1) {
            clientChannel.close();
            System.out.println("Not accepting clientChannel messages anymore");
        }
        if (ctIn.remaining() < need){
            ctIn.compact();
            return notEnoughData;
        }
        int ATYP2 =  ctIn.getInt(3) & 0xff;
        if (ATYP2 == 0x01) {
            need = 10;// for ipv4
        }

        byte[] frame = new byte[need];
        ctIn.get(frame);
        ctIn.compact();
        ByteArrayDataInput in = ByteStreams.newDataInput(frame);

        int VER = in.readUnsignedByte();
        int CMD = in.readUnsignedByte();
        int RSV = in.readUnsignedByte();
        int ATYP = in.readUnsignedByte();



        byte[] dstAddr = new byte[ATYP];
        in.readFully(dstAddr);
        int port = in.readUnsignedShort();

        if (VER == 0){  }
        if (CMD == 0){  }
        if (RSV == 0){  }
        if (ATYP == 0){  }
        String dstAddrStr = (dstAddr[0] & 0xFF) + "." + (dstAddr[0] & 0xFF) + "." +
                (dstAddr[0] & 0xFF) + "." + (dstAddr[0] & 0xFF);
        //чтобы учесть что байт может быть > 127 иначе отриицательное число будет
        String dstPortStr = String.valueOf(port);
        address = new InetSocketAddress(dstAddrStr , Integer.parseInt(dstPortStr));
        return OK;
    }

    public void preparePacketReplayWrite()  throws IOException {
/*
      +----+-----+-------+------+----------+----------+
      |VER | REP |  RSV  | ATYP | BND.ADDR | BND.PORT |
      +----+-----+-------+------+----------+----------+
      | 1  |  1  | X'00' |  1   | Variable |    2     |
      +----+-----+-------+------+----------+----------+
*/
        ctOut.clear();
        ctOut.put((byte)0x05); // VER
        ctOut.put((byte)0x00); // REP success
        ctOut.put((byte)0x00); // RSV
        ctOut.put((byte)0x01); // ATYP ipv4
        ctOut.putInt(0); // BND.ADDR 0.0.0.0
        ctOut.putShort((short)0); // BND.PORT 0
        ctOut.flip();

    }
    public void pipeWriteToRemote() throws IOException {
        remoteChannel.write(c2r);
    }
    public void pipeReadFromReomote() throws IOException {
        remoteChannel.read(r2c);
    }
    public void pipeWriteToClient() throws IOException {
        remoteChannel.write(c2r);
    }

    public void pipeReadFromClient() throws IOException {
        remoteChannel.write(c2r);
    }

    public boolean beginConnect(InetSocketAddress address) throws IOException {
        remoteChannel = SocketChannel.open();
        remoteChannel.configureBlocking(false);

        return remoteChannel.connect(address);
    }
    public void endConnect() throws IOException {
        remoteChannel.close();
    }
    public void writeAndSetKeyMode() throws IOException {
        SocketChannel client = (SocketChannel) clientKey.channel();

        int r = client.write(ctOut);
        if (r == -1) {
            client.close();
            System.out.println("Not accepting clientChannel messages anymore");
        }
    }

    private void enable(SelectionKey key, int op) {
        key.interestOps(key.interestOps() |  op);
    }
    private void disable(SelectionKey key, int op) {
        key.interestOps(key.interestOps() & ~ op);
    }

}
