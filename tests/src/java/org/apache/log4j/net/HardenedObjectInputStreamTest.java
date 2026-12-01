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
import java.io.InvalidObjectException;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.AbstractMap;
import java.util.Collections;
import java.util.HashSet;
import java.util.Hashtable;
import java.util.List;
import java.util.Properties;
import java.util.Set;

import junit.framework.TestCase;

import org.apache.log4j.Hierarchy;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.apache.log4j.MDC;
import org.apache.log4j.VectorAppender;
import org.apache.log4j.spi.LoggingEvent;
import org.apache.log4j.spi.RootLogger;

/**
 * Tests for {@link HardenedObjectInputStream} collection count limiting
 * that mitigates CVE-2023-26464.
 *
 * CVE-2023-26464: Deeply nested hash-based collection structures cause
 * exponential hashCode() computation during deserialization, leading
 * to Denial of Service. The fix limits the total number of Map/Collection
 * instances that can be deserialized in a single object graph, and the
 * number of hashCode() calls needed to hash each of them.
 */
public class HardenedObjectInputStreamTest extends TestCase {

    /** More logging events than collections allowed in one object graph. */
    public static final int EVENT_COUNT =HardenedObjectInputStream.MAX_COLLECTION_COUNT + 8;

    protected void setUp() {
        CountingLeaf.hashCodeCalls = 0;
    }

    protected void tearDown() {
        MDC.remove("key");
    }

    private byte[] serialize(Object obj) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(obj);
        oos.close();
        return bos.toByteArray();
    }

    private static void assertCollectionLimit(InvalidObjectException e) {
        assertTrue("Should mention collection limit: " + e.getMessage(),
                e.getMessage().indexOf("collection") != -1);
    }

    /**
     * Returns a HashSet holding a Hashtable that maps a key to the given
     * value, so that deserializing the HashSet calls the value's hashCode().
     * The Hashtable is added while still empty, which keeps building
     * payloads with an expensive hashCode() cheap.
     */
    public static Set hashedOnRead(Object value) {
        Hashtable table = new Hashtable();
        Set set = new HashSet();
        set.add(table);
        table.put("key", value);
        return set;
    }

    /**
     * CVE-2023-26464 payload: Hashtables nested depth levels deep, each one
     * mapping fanOut keys to the next one. Deserializing it calls hashCode()
     * on the innermost Hashtable fanOut^(depth - 1) times although it holds
     * only depth + 2 collections, well below the collection count limit.
     */
    public static Set nestedHashtables(int depth, int fanOut, Object leaf) {
        Hashtable[] levels = new Hashtable[depth];
        for (int i = depth - 1; i >= 0; i--) {
            levels[i] = new Hashtable();
            if (i == depth - 1) {
                levels[i].put("leaf", leaf);
            } else {
                for (int j = 0; j < fanOut; j++) {
                    levels[i].put("key" + j, levels[i + 1]);
                }
            }
        }
        return hashedOnRead(levels[0]);
    }

    private HardenedObjectInputStream countingStream(byte[] serialized) throws IOException {
        return new HardenedObjectInputStream(new ByteArrayInputStream(serialized),
                new String[] { CountingLeaf.class.getName() });
    }

    private void assertRejectedBeforeHashing(byte[] serialized) throws Exception {
        HardenedObjectInputStream hois = countingStream(serialized);
        try {
            hois.readObject();
            fail("Payload should be rejected, CountingLeaf.hashCode() was called "
                    + CountingLeaf.hashCodeCalls + " times");
        } catch (InvalidObjectException e) {
            assertCollectionLimit(e);
        } finally {
            hois.close();
        }
        assertTrue("CountingLeaf.hashCode() was called " + CountingLeaf.hashCodeCalls + " times",
                CountingLeaf.hashCodeCalls <= HardenedObjectInputStream.MAX_COLLECTION_WEIGHT);
    }

    /**
     * CVE-2023-26464: The exact attack payload from the logback advisory.
     * Deeply nested HashSet structures that cause exponential hashCode()
     * computation. The collection count limit must reject this before
     * the computation becomes dangerous.
     */
    public void testDeeplyNestedHashSetRejected() throws Exception {
        // Build the CVE-2023-26464 attack payload: deeply nested HashSets
        // that form a DAG causing O(2^N) hashCode() computation
        Set root = new HashSet();
        Set s1 = root;
        Set s2 = new HashSet();
        for (int i = 0; i < 100; i++) {
            Set t1 = new HashSet();
            Set t2 = new HashSet();
            t1.add("foo");
            s1.add(t1);
            s1.add(t2);
            s2.add(t1);
            s2.add(t2);
            s1 = t1;
            s2 = t2;
        }
        byte[] serialized = serialize(root);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        try {
            hois.readObject();
            fail("Deeply nested HashSet should be rejected due to collection count limit");
        } catch (InvalidObjectException e) {
            // Our resolveObject-based collection count limit caught it (pre-JDK 9)
            assertCollectionLimit(e);
        } catch (java.io.InvalidClassException e) {
            // On JDK 9+, the built-in ObjectInputFilter may reject it first
            // with "filter status: REJECTED". Either way, the attack is blocked.
        } finally {
            hois.close();
        }
    }

    /**
     * Nested Hashtables that each reference the next one many times: only
     * eight collections, yet hashing them calls hashCode() on the innermost
     * value 20^5 times. Each additional level multiplies that by 20.
     */
    public void testNestedHashtableFanOutRejected() throws Exception {
        assertRejectedBeforeHashing(serialize(nestedHashtables(6, 20, new CountingLeaf())));
    }

    /**
     * Map.Entry instances are hashed like collections: every entry of this
     * chain has the next one as both key and value, so hashing the first
     * one calls hashCode() on the last one 2^24 times.
     */
    public void testNestedMapEntryFanOutRejected() throws Exception {
        Object entry = new CountingLeaf();
        for (int i = 0; i < 24; i++) {
            entry = new AbstractMap.SimpleEntry(entry, entry);
        }
        assertRejectedBeforeHashing(serialize(hashedOnRead(entry)));
    }

    /**
     * Collections.nCopies lists are tiny on the wire whatever their size:
     * hashing these three lists calls hashCode() on the leaf 10^7 times.
     */
    public void testNestedCopiesListRejected() throws Exception {
        List list = Collections.nCopies(100, new CountingLeaf());
        list = Collections.nCopies(1000, list);
        list = Collections.nCopies(100, list);
        assertRejectedBeforeHashing(serialize(hashedOnRead(list)));
    }

    /**
     * A Properties object deserializes its defaults after its own entries,
     * so defaults referencing it would see a collection that is still being
     * read. Each defaults here maps 20 keys to its own Properties, and each
     * Properties maps a key to the previous defaults: hashing the last
     * Properties calls hashCode() on the leaf 20^5 times.
     */
    public void testCollectionReferencingIncompleteCollectionRejected() throws Exception {
        Object[] chain = new Object[6];
        Properties previousDefaults = null;
        for (int i = 0; i < chain.length; i++) {
            Properties defaults = new Properties();
            Properties properties = new Properties(defaults);
            for (int j = 0; j < 20; j++) {
                defaults.put("key" + j, properties);
            }
            if (previousDefaults == null) {
                properties.put("leaf", new CountingLeaf());
            } else {
                properties.put("defaults", previousDefaults);
            }
            chain[i] = properties;
            previousDefaults = defaults;
        }
        // read in order, the last element hashing the last Properties
        Object[] payload = new Object[] { chain, hashedOnRead(chain[chain.length - 1]) };
        assertRejectedBeforeHashing(serialize(payload));
    }

    /**
     * A moderate number of nested collections (within the limit) should
     * still be allowed. This tests that normal LoggingEvent-like payloads
     * with a few Hashtables work fine.
     */
    public void testModerateCollectionsAllowed() throws Exception {
        // Simulate a LoggingEvent with MDC (Hashtable) containing a few entries
        Hashtable mdc = new Hashtable();
        mdc.put("user", "alice");
        mdc.put("session", "abc123");
        mdc.put("requestId", "req-456");
        byte[] serialized = serialize(mdc);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        Object result = hois.readObject();
        assertTrue(result instanceof Hashtable);
        assertEquals("alice", ((Hashtable) result).get("user"));
        hois.close();
    }

    /**
     * Collections that are shared, but not to the point of making hashCode()
     * expensive, are still allowed.
     */
    public void testSharedCollectionsAllowed() throws Exception {
        Hashtable shared = new Hashtable();
        shared.put("user", "alice");
        Hashtable mdc = new Hashtable();
        for (int i = 0; i < 100; i++) {
            mdc.put("key" + i, shared);
        }
        Set set = new HashSet();
        set.add(mdc);
        set.add(shared);

        HardenedObjectInputStream hois = countingStream(serialize(set));
        Set result = (Set) hois.readObject();
        assertEquals(2, result.size());
        hois.close();
    }

    /**
     * Simple non-collection objects should work unaffected.
     */
    public void testStringAllowed() throws Exception {
        byte[] serialized = serialize("hello world");

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        assertEquals("hello world", hois.readObject());
        hois.close();
    }

    /**
     * Each object read with readAdaptedObject gets its own budget, so that a
     * stream may carry more logging events than collections allowed in one
     * object graph.
     */
    public void testReadAdaptedObjectResetsLimits() throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        for (int i = 0; i < EVENT_COUNT; i++) {
            Hashtable mdc = new Hashtable();
            mdc.put("index", String.valueOf(i));
            oos.writeObject(mdc);
            oos.reset();
        }
        oos.close();

        HardenedObjectInputStream hois = new HardenedObjectInputStream(
                new ByteArrayInputStream(bos.toByteArray()), new String[0]);
        for (int i = 0; i < EVENT_COUNT; i++) {
            Hashtable mdc = (Hashtable) hois.readAdaptedObject();
            assertEquals(String.valueOf(i), mdc.get("index"));
        }
        hois.close();
    }

    /**
     * Sends logging events followed by the CVE-2023-26464 payload to a
     * SocketNode, as a malicious client of SocketServer or SimpleSocketServer
     * would. Hashing this payload would take 100^7 hashCode() calls.
     */
    public void testSocketNodeRejectsNestedHashtables() throws Exception {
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
            nodeThread.setDaemon(true);
            nodeThread.start();

            // each event carries its MDC in a Hashtable
            MDC.put("key", "value");
            Logger logger = Logger.getLogger("org.apache.log4j.net.remote");
            for (int i = 0; i < EVENT_COUNT; i++) {
                oos.writeObject(new LoggingEvent(Logger.class.getName(), logger, Level.WARN, "event " + i, null));
                oos.reset();
            }
            oos.writeObject(nestedHashtables(8, 100, "leaf"));
            oos.flush();

            // VectorAppender takes 100 ms per event
            nodeThread.join(30000);
            assertFalse("SocketNode is still deserializing the nested Hashtables", nodeThread.isAlive());

            assertEquals(EVENT_COUNT, appender.getVector().size());
            LoggingEvent last = (LoggingEvent) appender.getVector().lastElement();
            assertEquals("event " + (EVENT_COUNT - 1), last.getRenderedMessage());
            assertEquals("value", last.getProperties().get("key"));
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
     * Counts the calls to its hashCode() method.
     */
    public static class CountingLeaf implements Serializable {
        private static final long serialVersionUID = 1L;

        static int hashCodeCalls = 0;

        public int hashCode() {
            hashCodeCalls++;
            return 1;
        }
    }
}
