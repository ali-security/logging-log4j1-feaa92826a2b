/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.log4j.chainsaw;

import java.io.ObjectOutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;

import junit.framework.TestCase;

import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.apache.log4j.MDC;
import org.apache.log4j.net.HardenedObjectInputStreamTest;
import org.apache.log4j.spi.LoggingEvent;

/**
 * Tests that Chainsaw's {@link LoggingReceiver} rejects the nested
 * hash-based collections of CVE-2023-26464.
 */
public class LoggingReceiverTest extends TestCase {

    static final int EVENT_COUNT = HardenedObjectInputStreamTest.EVENT_COUNT;

    protected void tearDown() {
        MDC.remove("key");
    }

    /**
     * Sends logging events followed by the CVE-2023-26464 payload to
     * Chainsaw, as a malicious SocketAppender would. Hashing this payload
     * would take 100^7 hashCode() calls.
     */
    public void testReceiverRejectsNestedHashtables() throws Exception {
        ServerSocket probe = new ServerSocket(0);
        int port = probe.getLocalPort();
        probe.close();

        MyTableModel model = new MyTableModel();
        new LoggingReceiver(model, port).start();

        Socket socket = new Socket(InetAddress.getByName("127.0.0.1"), port);
        try {
            socket.setSoTimeout(30000);
            ObjectOutputStream oos = new ObjectOutputStream(socket.getOutputStream());

            // each event carries its MDC in a Hashtable
            MDC.put("key", "value");
            Logger logger = Logger.getLogger("org.apache.log4j.chainsaw.remote");
            for (int i = 0; i < EVENT_COUNT; i++) {
                oos.writeObject(new LoggingEvent(Logger.class.getName(), logger, Level.WARN, "event " + i, null));
                oos.reset();
            }
            oos.writeObject(HardenedObjectInputStreamTest.nestedHashtables(8, 100, "leaf"));
            oos.flush();

            // the receiver closes the connection once it rejects the payload
            try {
                assertEquals(-1, socket.getInputStream().read());
            } catch (SocketTimeoutException e) {
                fail("LoggingReceiver is still deserializing the nested Hashtables");
            } catch (SocketException e) {
                // reset, the connection was closed with the payload partly unread
            }
        } finally {
            socket.close();
        }

        // the model takes in the received events every second
        for (int i = 0; i < 100 && model.getRowCount() < EVENT_COUNT; i++) {
            Thread.sleep(100);
        }
        assertEquals(EVENT_COUNT, model.getRowCount());
    }
}
