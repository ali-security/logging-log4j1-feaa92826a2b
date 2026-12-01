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
package org.apache.log4j.net;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InvalidClassException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.List;

import junit.framework.TestCase;

import org.apache.log4j.Hierarchy;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.apache.log4j.MDC;
import org.apache.log4j.NDC;
import org.apache.log4j.VectorAppender;
import org.apache.log4j.spi.LoggingEvent;
import org.apache.log4j.spi.RootLogger;

/**
 * Tests that {@link HardenedLoggingEventInputStream} and {@link SocketNode}
 * only deserialize logging events and refuse any other class (CVE-2019-17571).
 */
public class HardenedLoggingEventInputStreamTest extends TestCase {

    public HardenedLoggingEventInputStreamTest(final String name) {
        super(name);
    }

    protected void setUp() {
        RecordingPayload.deserialized = false;
        NDC.clear();
    }

    protected void tearDown() {
        RecordingPayload.deserialized = false;
        MDC.remove("key");
        NDC.remove();
    }

    private static byte[] serialize(final Object obj) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(obj);
        oos.flush();
        oos.close();
        return bos.toByteArray();
    }

    private static HardenedLoggingEventInputStream hardened(final byte[] data) throws IOException {
        return new HardenedLoggingEventInputStream(new ByteArrayInputStream(data));
    }

    private static void assertRejected(final InvalidClassException e, final String className) {
        String message = e.getMessage();
        assertTrue(message, message.indexOf("Unauthorized deserialization attempt") != -1);
        assertTrue(message, message.indexOf(className) != -1);
    }

    private static LoggingEvent createEvent(final String message, final Throwable t) {
        Logger logger = Logger.getLogger("org.apache.log4j.net.remote");
        LoggingEvent event = new LoggingEvent(Logger.class.getName(), logger, Level.WARN, message, t);
        // trigger the lazy fields so that they are serialized as well
        event.getNDC();
        event.getThreadName();
        event.getMDCCopy();
        event.getRenderedMessage();
        event.getThrowableStrRep();
        event.getLocationInformation();
        return event;
    }

    public void testLoggingEventIsDeserialized() throws Exception {
        MDC.put("key", "value");
        NDC.push("ndc");
        LoggingEvent event = createEvent("hello", new Exception("testing"));

        LoggingEvent read = (LoggingEvent) hardened(serialize(event)).readObject();

        assertEquals("org.apache.log4j.net.remote", read.getLoggerName());
        assertEquals(Level.WARN, read.getLevel());
        assertEquals("hello", read.getRenderedMessage());
        assertEquals("value", read.getMDC("key"));
        assertEquals("ndc", read.getNDC());
        assertNotNull(read.getLocationInformation());
        String[] rep = read.getThrowableStrRep();
        assertNotNull(rep);
        assertEquals("java.lang.Exception: testing", rep[0]);
    }

    public void testUnauthorizedClassIsRejected() throws Exception {
        byte[] data = serialize(new BadPayload("x"));

        // a plain ObjectInputStream runs the payload's readObject method
        try {
            new ObjectInputStream(new ByteArrayInputStream(data)).readObject();
            fail("BadPayload.readObject should have been invoked");
        } catch (IllegalStateException expected) {
        }

        try {
            hardened(data).readObject();
            fail("BadPayload must not be deserialized");
        } catch (InvalidClassException e) {
            assertRejected(e, BadPayload.class.getName());
        }
    }

    public void testUnauthorizedClassNestedInMDCIsRejected() throws Exception {
        // the MDC carries objects as is
        MDC.put("key", new BadPayload("x"));
        byte[] data = serialize(createEvent("hello", null));

        try {
            hardened(data).readObject();
            fail("BadPayload nested in the MDC must not be deserialized");
        } catch (InvalidClassException e) {
            assertRejected(e, BadPayload.class.getName());
        }
    }

    public void testUnauthorizedClassNestedInCollectionIsRejected() throws Exception {
        Hashtable table = new Hashtable();
        table.put("key", new RecordingPayload("x"));
        byte[] data = serialize(table);

        try {
            hardened(data).readObject();
            fail("RecordingPayload nested in a Hashtable must not be deserialized");
        } catch (InvalidClassException e) {
            assertRejected(e, RecordingPayload.class.getName());
        }
        assertFalse(RecordingPayload.deserialized);
    }

    public void testUnauthorizedArrayIsRejected() throws Exception {
        byte[] data = serialize(new BadPayload[] { new BadPayload("x") });

        try {
            hardened(data).readObject();
            fail("BadPayload[] must not be deserialized");
        } catch (InvalidClassException e) {
            assertRejected(e, "[L" + BadPayload.class.getName() + ";");
        }
    }

    public void testJavaLangArrayIsAccepted() throws Exception {
        String[] read = (String[]) hardened(serialize(new String[] { "a", "b" })).readObject();
        assertEquals(2, read.length);
        assertEquals("b", read[1]);
    }

    public void testAdditionalAuthorizedClassIsAccepted() throws Exception {
        List additional = new ArrayList();
        additional.add(RecordingPayload.class.getName());
        byte[] data = serialize(new RecordingPayload("allowed"));

        HardenedLoggingEventInputStream his =
            new HardenedLoggingEventInputStream(new ByteArrayInputStream(data), additional);
        RecordingPayload read = (RecordingPayload) his.readObject();

        assertEquals("allowed", read.data);
        assertTrue(RecordingPayload.deserialized);
    }

    public void testHardenedObjectInputStreamWhitelist() throws Exception {
        byte[] data = serialize(new RecordingPayload("allowed"));

        HardenedObjectInputStream allowed = new HardenedObjectInputStream(
            new ByteArrayInputStream(data), new String[] { RecordingPayload.class.getName() });
        assertEquals("allowed", ((RecordingPayload) allowed.readObject()).data);

        RecordingPayload.deserialized = false;
        HardenedObjectInputStream denied = new HardenedObjectInputStream(
            new ByteArrayInputStream(data), (String[]) null);
        try {
            denied.readObject();
            fail("RecordingPayload must not be deserialized");
        } catch (InvalidClassException e) {
            assertRejected(e, RecordingPayload.class.getName());
        }
        assertFalse(RecordingPayload.deserialized);
    }

    /**
     * Sends a legitimate logging event followed by a payload of an
     * unauthorized class to a SocketNode, as a malicious client of
     * SocketServer or SimpleSocketServer would.
     */
    public void testSocketNodeRejectsUnauthorizedClass() throws Exception {
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        ServerSocket serverSocket = new ServerSocket(0, 1, loopback);
        Socket clientSocket = null;
        Socket nodeSocket = null;
        try {
            clientSocket = new Socket(loopback, serverSocket.getLocalPort());
            nodeSocket = serverSocket.accept();
            ObjectOutputStream oos = new ObjectOutputStream(clientSocket.getOutputStream());
            oos.flush();

            Hierarchy hierarchy = new Hierarchy(new RootLogger(Level.DEBUG));
            VectorAppender appender = new VectorAppender();
            hierarchy.getRootLogger().addAppender(appender);

            Thread nodeThread = new Thread(new SocketNode(nodeSocket, hierarchy));
            nodeThread.start();

            oos.writeObject(createEvent("legitimate", new Exception("testing")));
            oos.writeObject(new RecordingPayload("malicious"));
            oos.flush();

            nodeThread.join(30000);
            assertFalse("SocketNode should have closed the connection", nodeThread.isAlive());
            assertFalse("SocketNode deserialized an unauthorized class", RecordingPayload.deserialized);

            assertEquals(1, appender.getVector().size());
            LoggingEvent received = (LoggingEvent) appender.getVector().elementAt(0);
            assertEquals("legitimate", received.getRenderedMessage());
            assertEquals("java.lang.Exception: testing", received.getThrowableStrRep()[0]);
        } finally {
            if (clientSocket != null) {
                clientSocket.close();
            }
            if (nodeSocket != null) {
                nodeSocket.close();
            }
            serverSocket.close();
        }
    }

    /**
     * Stands in for a deserialization gadget: records that its readObject
     * method was executed.
     */
    public static class RecordingPayload implements Serializable {
        private static final long serialVersionUID = 1L;

        static volatile boolean deserialized = false;

        final String data;

        public RecordingPayload(final String data) {
            this.data = data;
        }

        private void readObject(final ObjectInputStream in) throws IOException, ClassNotFoundException {
            in.defaultReadObject();
            deserialized = true;
        }
    }
}
