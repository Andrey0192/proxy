package org.example;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.channels.*;
import java.util.Iterator;
import java.util.Set;

public class Server {
    private final int port;

    //  8.8.8.8:53
    private static final InetSocketAddress DNS_RESOLVER = new InetSocketAddress("1.1.1.1", 53);
    private static final long DNS_TIMEOUT_MS = 8_000;

    public Server(int port) {
        this.port = port;
    }

    public void start() throws IOException {
        Selector selector = Selector.open();

        // TCP acceptor
        ServerSocketChannel server = ServerSocketChannel.open();
        server.configureBlocking(false);
        server.bind(new InetSocketAddress("0.0.0.0", port));
        server.register(selector, SelectionKey.OP_ACCEPT);

        // UDP DNS socket
        DatagramChannel dnsCh = DatagramChannel.open();
        dnsCh.configureBlocking(false);
        dnsCh.bind(new InetSocketAddress(0));

        DnsClient dns = new DnsClient(dnsCh, DNS_RESOLVER, DNS_TIMEOUT_MS);
        SelectionKey dnsKey = dnsCh.register(selector, SelectionKey.OP_READ);
        dnsKey.attach(dns);

        while (true) {
            selector.select();

            // sweep DNS timeouts (без доп. тредов)
            dns.sweepTimeouts(System.currentTimeMillis());

            Set<SelectionKey> keys = selector.selectedKeys();
            Iterator<SelectionKey> it = keys.iterator();

            while (it.hasNext()) {
                SelectionKey key = it.next();
                it.remove();

                try {
                    if (!key.isValid()) continue;

                    // DNS events
                    if (key.channel() instanceof DatagramChannel) {
                        DnsClient d = (DnsClient) key.attachment();
                        if (key.isReadable()) d.onReadable();
                        continue;
                    }

                    // Accept new client
                    if (key.isAcceptable()) {
                        SocketChannel client = server.accept();
                        if (client == null) continue;
                        client.configureBlocking(false);

                        SelectionKey clientKey = client.register(selector, SelectionKey.OP_READ);
                        Session session = new Session(clientKey, dns);
                        clientKey.attach(session);
                        continue;
                    }

                    // Client / Remote events
                    Session session = (Session) key.attachment();
                    if (session == null) continue;

                    if (key.isConnectable()) session.onConnectable(key);
                    if (key.isReadable())    session.onReadable(key);
                    if (key.isWritable())    session.onWritable(key);

                } catch (CancelledKeyException ignored) {
                    // ключ могли cancel/close внутри Session прямо во время обработки
                }
            }
        }
    }
}
