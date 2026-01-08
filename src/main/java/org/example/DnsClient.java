package org.example;

import org.xbill.DNS.*;
import org.xbill.DNS.Record;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.util.*;

public final class DnsClient {
    private static final int MAX_RX = 2048;

    private final DatagramChannel ch;
    private final InetSocketAddress resolver;
    private final long timeoutMs;

    private final ByteBuffer rx = ByteBuffer.allocate(MAX_RX);

    private static final class Pending {
        final Session session;
        final long sentAtMs;

        Pending(Session session, long sentAtMs) {
            this.session = session;
            this.sentAtMs = sentAtMs;
        }
    }

    // txid -> pending
    private final Map<Integer, Pending> pending = new HashMap<>();

    public DnsClient(DatagramChannel ch, InetSocketAddress resolver, long timeoutMs) {
        this.ch = ch;
        this.resolver = resolver;
        this.timeoutMs = timeoutMs;
    }

    public void queryA(String host, Session session) throws IOException {
        String fqdn = host.endsWith(".") ? host : host + ".";
        Record question = Record.newRecord(Name.fromString(fqdn), Type.A, DClass.IN);
        Message query = Message.newQuery(question);
        int txid = query.getHeader().getID();

        pending.put(txid, new Pending(session, System.currentTimeMillis()));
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
        Pending p = pending.remove(txid);
        if (p == null) return; // не наш/уже таймаут

        // RCODE
        if (resp.getRcode() != Rcode.NOERROR) {
            p.session.onDnsFailed();
            return;
        }

        InetAddress ip = extractFirstA(resp);
        if (ip != null) {
            p.session.onDnsResolved(ip);
            return;
        }

        String cname = extractFirstCname(resp);
        if (cname != null) {
            p.session.onDnsCname(cname);
            return;
        }

        p.session.onDnsFailed();
    }

    public void sweepTimeouts(long nowMs) {
        if (pending.isEmpty()) return;

        List<Session> expired = new ArrayList<>();
        Iterator<Map.Entry<Integer, Pending>> it = pending.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<Integer, Pending> e = it.next();
            if (nowMs - e.getValue().sentAtMs >= timeoutMs) {
                expired.add(e.getValue().session);
                it.remove();
            }
        }

        for (Session s : expired) {
            try {
                s.onDnsTimeout();
            } catch (IOException ignored) {
                // сессия могла уже закрыться
            }
        }
    }

    private static InetAddress extractFirstA(Message resp) {
        InetAddress ip = findA(resp.getSectionArray(Section.ANSWER));
        if (ip != null) return ip;

        // иногда A лежит в ADDITIONAL
        ip = findA(resp.getSectionArray(Section.ADDITIONAL));
        if (ip != null) return ip;

        return null;
    }

    private static InetAddress findA(Record[] records) {
        for (Record r : records) {
            if (r instanceof ARecord a) return a.getAddress();
        }
        return null;
    }

    private static String extractFirstCname(Message resp) {
        for (Record r : resp.getSectionArray(Section.ANSWER)) {
            if (r instanceof CNAMERecord c) {
                return c.getTarget().toString(true); // без trailing dot
            }
        }
        return null;
    }
}
