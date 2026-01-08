package org.example;

public class Main {
    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("Usage: <port>");
            System.exit(2);
        }
        int port = Integer.parseInt(args[0]);
        new Server(port).start();
    }
}
