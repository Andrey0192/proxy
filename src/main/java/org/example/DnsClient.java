package org.example;

import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.util.HashMap;
import java.util.Map;

public final class DnsClient {
    private final DatagramChannel ch;
    private final InetSocketAddress resolver;
    private final ByteBuffer rx = ByteBuffer.allocate(2048);

    // txid -> session
    private final Map<Integer, Session> pending = new HashMap<>();

    public DnsClient(DatagramChannel ch, InetSocketAddress resolver) {
        this.ch = ch;
        this.resolver = resolver;
    }

    public void queryA(String host, Session session) throws IOException {
        String fqdn = host.endsWith(".") ? host : host + ".";

        Record question = Record.newRecord(Name.fromString(fqdn), Type.A, DClass.IN);
        Message query = Message.newQuery(question);
        int txid = query.getHeader().getID();

        pending.put(txid, session);

        byte[] wire = query.toWire();
        ch.send(ByteBuffer.wrap(wire), resolver);
    }

    public void onReadable() throws IOException {
        rx.clear();
        InetSocketAddress from = (InetSocketAddress) ch.receive(rx);
        if (from == null) return;

        rx.flip();
        byte[] bytes = new byte[rx.remaining()];
        rx.get(bytes);

        Message resp;
        try {
            resp = new Message(bytes);
        } catch (IOException e) {
            return;
        }

        int txid = resp.getHeader().getID();
        Session session = pending.remove(txid);
        if (session == null) return;

        InetAddress ip = extractFirstA(resp);
        if (ip == null) session.onDnsFailed();
        else session.onDnsResolved(ip);
    }

    private static InetAddress extractFirstA(Message resp) {
        Record[] answers = resp.getSectionArray(Section.ANSWER);
        for (Record r : answers) {
            if (r instanceof ARecord a) return a.getAddress();
        }
        return null;
    }
}
