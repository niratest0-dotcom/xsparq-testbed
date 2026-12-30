package com.xsparq.testbed.transfer;

import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;

/** Synthetic fixture: prepare an SSH session; never connect or transfer data. */
public final class FileTransferService {
    private FileTransferService() {}

    public static void main(String[] args) throws Exception {
        JSch client = new JSch();
        Session session = client.getSession("mission-service", "127.0.0.1", 2222);
        if (session.isConnected()) {
            throw new IllegalStateException("Fixture must not establish a connection");
        }
        System.out.printf("Prepared synthetic mission document transfer via JSch %s%n",
                JSch.class.getPackage().getImplementationVersion());
        System.out.printf("Destination: %s:%d; connected: %s%n",
                session.getHost(), session.getPort(), session.isConnected());
    }
}
