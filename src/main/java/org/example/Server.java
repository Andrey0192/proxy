package org.example;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.Iterator;
import java.util.Set;


public class Server {
    private static Boolean isRunning = true;
    private static final Integer port = 12345;
    private static final String host = "127.0.0.1";

    public void start() throws IOException {
        Selector selector = Selector.open();
        ServerSocketChannel serverSocketChannel = ServerSocketChannel.open();
        serverSocketChannel.configureBlocking(false);
        serverSocketChannel.bind(new InetSocketAddress(host, port));
        serverSocketChannel.register(selector, SelectionKey.OP_ACCEPT);
//        InetSocketAddress address = new InetSocketAddress(host, port);



        while(isRunning){
            selector.select();
            Set<SelectionKey> selectedKeys = selector.selectedKeys();
            Iterator<SelectionKey> iterator = selectedKeys.iterator();
            while(iterator.hasNext()){
                SelectionKey remoteKey = iterator.next();

                if (!remoteKey.isValid()) {
                    iterator.remove();
                    continue;
                }
                if(remoteKey.isAcceptable()){

                    register(selector,serverSocketChannel);
                }
                if(remoteKey.isReadable()){
                    Session session = (Session) remoteKey.attachment();
                    session.onRead();
                }
                if (remoteKey.isConnectable()){
                    Session session = (Session) remoteKey.attachment();
                    session.onConnectable(remoteKey);
                }

                if(remoteKey.isWritable()){
                    Session session = (Session) remoteKey.attachment();

                    session.onWrite();
                }

                iterator.remove();
            }

        }
    }
    public void register(Selector selector, ServerSocketChannel serverSocketChannel) throws IOException {
        SocketChannel channel =  serverSocketChannel.accept();
        channel.configureBlocking(false);
        SelectionKey clientKey = channel.register(selector, SelectionKey.OP_READ);
        Session session = new Session(clientKey);
        clientKey.attach(session);
    }


}
