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

import java.io.IOException;
import java.io.InputStream;
import java.io.InvalidClassException;
import java.io.InvalidObjectException;
import java.io.ObjectInputStream;
import java.io.ObjectStreamClass;
import java.util.ArrayList;
import java.util.Collection;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

/**
 * HardenedObjectInputStream restricts the set of classes that can be
 * deserialized to a set of explicitly whitelisted classes. This prevents
 * certain type of attacks from being successful.
 * 
 * <p>
 * It is assumed that classes in the "java.lang" and "java.util" packages are
 * always authorized.
 * </p>
 *
 *        === Copied from the logback project with permission ==
 */
public class HardenedObjectInputStream extends ObjectInputStream {

	static final String ARRAY_CLASS_PREFIX = "[L";
	final List whitelistedClassNames;
	final static String[] JAVA_PACKAGES = new String[] { "java.lang", "java.util", ARRAY_CLASS_PREFIX + "java.lang" };

	/**
	 * Maximum number of Map/Collection/Map.Entry instances allowed during
	 * deserialization of a single object graph. This mitigates CVE-2023-26464
	 * where deeply nested hash-based collections cause exponential hashCode()
	 * computation.
	 *
	 * A normal LoggingEvent has 1-2 collections (MDC Hashtable, properties).
	 */
	static final int MAX_COLLECTION_COUNT = 32;

	/**
	 * Maximum weight of a deserialized Map, Collection or Map.Entry. The weight
	 * is the number of elements, keys and values reachable from it, a nested
	 * collection being counted again each time it is referenced. It bounds the
	 * number of hashCode() calls needed to hash the object, which a limit on
	 * the number of collections alone does not: a few nested Hashtables that
	 * each reference the next one many times are enough to make hashCode()
	 * run for hours (CVE-2023-26464).
	 */
	static final int MAX_COLLECTION_WEIGHT = 10000;

	private int collectionCount = 0;

	/**
	 * Weights of the Map, Collection and Map.Entry instances deserialized so
	 * far, keyed by identity so that no hashCode() is ever called on them.
	 */
	private final Map collectionWeights = new IdentityHashMap();

	public HardenedObjectInputStream(InputStream in, String[] whilelist) throws IOException {
		super(in);
		enableResolveObject(true);

		this.whitelistedClassNames = new ArrayList();
		if (whilelist != null) {
			for (int i = 0; i < whilelist.length; i++) {
				this.whitelistedClassNames.add(whilelist[i]);
			}
		}
	}

	public HardenedObjectInputStream(InputStream in, List whitelist) throws IOException {
		super(in);
		enableResolveObject(true);

		this.whitelistedClassNames = new ArrayList();
		this.whitelistedClassNames.addAll(whitelist);
	}

	protected Class resolveClass(ObjectStreamClass anObjectStreamClass) throws IOException, ClassNotFoundException {

		String incomingClassName = anObjectStreamClass.getName();

		if (!isWhitelisted(incomingClassName)) {
			throw new InvalidClassException("Unauthorized deserialization attempt", incomingClassName);
		}

		return super.resolveClass(anObjectStreamClass);
	}

	private boolean isWhitelisted(String incomingClassName) {
		for (int i = 0; i < JAVA_PACKAGES.length; i++) {
			if (incomingClassName.startsWith(JAVA_PACKAGES[i]))
				return true;
		}
		for (int i = 0; i < whitelistedClassNames.size(); i++) {
			String whiteListed = (String) whitelistedClassNames.get(i);
			if (incomingClassName.equals(whiteListed))
				return true;
		}
		return false;
	}

	/**
	 * Reads an object from the stream, resetting the collection counter
	 * and weights so that each top-level readObject call gets its own budget.
	 * Callers should use this instead of {@link #readObject()} directly
	 * when reading multiple objects from the same stream.
	 */
	public Object readAdaptedObject() throws IOException, ClassNotFoundException {
		collectionCount = 0;
		collectionWeights.clear();
		return readObject();
	}

	/**
	 * Counts and weighs Map, Collection and Map.Entry instances during
	 * deserialization to prevent CVE-2023-26464: deeply nested hash-based
	 * collections cause exponential hashCode() computation during
	 * deserialization.
	 *
	 * An object is resolved once it has been completely read, and before the
	 * collection containing it calls its hashCode(), so an object rejected
	 * here is never hashed.
	 */
	protected Object resolveObject(Object obj) throws IOException {
		if (isCollection(obj)) {
			collectionCount++;
			if (collectionCount > MAX_COLLECTION_COUNT) {
				throw new InvalidObjectException(
					"Exceeded maximum number of collection objects during deserialization: "
					+ MAX_COLLECTION_COUNT
					+ ". Possible CVE-2023-26464 attack via nested collections.");
			}
			collectionWeights.put(obj, new Integer(weigh(obj)));
		}
		return super.resolveObject(obj);
	}

	private static boolean isCollection(Object obj) {
		return obj instanceof Map || obj instanceof Collection || obj instanceof Map.Entry;
	}

	/**
	 * Computes the weight of a completely read Map, Collection or Map.Entry
	 * from the weights of the objects it references. Iteration stops as soon
	 * as the limit is exceeded, each element adding at least one.
	 */
	private int weigh(Object collection) throws InvalidObjectException {
		int weight = 1;
		if (collection instanceof Map) {
			Iterator it = ((Map) collection).entrySet().iterator();
			while (weight <= MAX_COLLECTION_WEIGHT && it.hasNext()) {
				Map.Entry entry = (Map.Entry) it.next();
				weight += weightOf(entry.getKey()) + weightOf(entry.getValue());
			}
		} else if (collection instanceof Collection) {
			Iterator it = ((Collection) collection).iterator();
			while (weight <= MAX_COLLECTION_WEIGHT && it.hasNext()) {
				weight += weightOf(it.next());
			}
		} else {
			Map.Entry entry = (Map.Entry) collection;
			weight += weightOf(entry.getKey()) + weightOf(entry.getValue());
		}
		if (weight > MAX_COLLECTION_WEIGHT) {
			throw new InvalidObjectException(
				"Exceeded maximum weight of a collection object during deserialization: "
				+ MAX_COLLECTION_WEIGHT
				+ ". Possible CVE-2023-26464 attack via nested collections.");
		}
		return weight;
	}

	private int weightOf(Object obj) throws InvalidObjectException {
		if (!isCollection(obj)) {
			return 1;
		}
		Integer weight = (Integer) collectionWeights.get(obj);
		if (weight == null) {
			// The collection is still being read: it contains, directly or
			// not, the collection referencing it and could keep growing.
			throw new InvalidObjectException(
				"A collection object references a collection object that is not completely deserialized."
				+ " Possible CVE-2023-26464 attack via nested collections.");
		}
		return weight.intValue();
	}

	protected void addToWhitelist(List additionalAuthorizedClasses) {
		whitelistedClassNames.addAll(additionalAuthorizedClasses);
	}
}