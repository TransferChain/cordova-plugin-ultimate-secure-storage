package com.transferchain.securestoragetests;

import android.content.Context;
import android.content.Intent;
import androidx.appcompat.app.AppCompatActivity;
import androidx.biometric.BiometricManager;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import com.transferchain.securestorage.UltraSecureStorage;
import java.util.UUID;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Future;
import org.junit.Ignore;
import org.apache.cordova.CallbackContext;
import org.apache.cordova.CordovaInterface;
import org.apache.cordova.CordovaPlugin;
import org.apache.cordova.CordovaPreferences;
import org.apache.cordova.PluginResult;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class SecureStoragePluginTest {
    private ExecutorService pool;
    private TestCordova cordova;

    @Before public void setUp() {
        pool = Executors.newFixedThreadPool(2);
        InstrumentationRegistry.getInstrumentation().runOnMainSync(() -> cordova = new TestCordova(pool));
    }

    @After public void tearDown() throws Exception {
        pool.shutdown();
        assertTrue("Native work did not finish", pool.awaitTermination(60, TimeUnit.SECONDS));
    }

    private PluginResult call(CordovaPlugin plugin, String action, JSONArray args) throws Exception {
        // Initialize each storage instance once; lifecycle tests reuse its state.
        if (plugin.cordova == null) plugin.privateInitialize("test", cordova, null, new CordovaPreferences());
        Capture callback = new Capture();
        assertTrue(plugin.execute(action, args, callback));
        assertTrue("Native callback timed out", callback.done.await(60, TimeUnit.SECONDS));
        assertEquals(1, callback.count);
        return callback.result;
    }

    private PluginResult ok(CordovaPlugin plugin, String action, JSONArray args) throws Exception {
        PluginResult result = call(plugin, action, args);
        assertEquals("Native operation rejected", PluginResult.Status.OK.ordinal(), result.getStatus());
        return result;
    }

    private void rejects(CordovaPlugin plugin, String action, JSONArray args, String code) throws Exception {
        PluginResult result = call(plugin, action, args);
        assertEquals(PluginResult.Status.ERROR.ordinal(), result.getStatus());
        JSONObject error = new JSONObject(result.getMessage());
        assertEquals(code, error.getString("code"));
        assertFalse(error.getString("message").isEmpty());
    }

    private String message(CordovaPlugin plugin, String action, JSONArray args) throws Exception {
        PluginResult result = call(plugin, action, args);
        assertEquals(PluginResult.Status.ERROR.ordinal(), result.getStatus());
        return new JSONObject(result.getMessage()).getString("message");
    }

    private static String uniqueKey() { return "native-test-" + UUID.randomUUID(); }
    private static boolean flag(PluginResult result) { return Boolean.parseBoolean(result.getMessage()); }
    private static String text(PluginResult result) throws Exception {
        return new JSONArray("[" + result.getMessage() + "]").getString(0);
    }

    @Test public void v1BatchOrderMissingMalformedAndTamper() throws Exception {
        UltraSecureStorage plugin = new UltraSecureStorage();
        String first = uniqueKey(), second = uniqueKey(), absent = uniqueKey();
        try {
            ok(plugin, "set", new JSONArray().put(first).put(""));
            ok(plugin, "set", new JSONArray().put(second).put("synthetic-second"));
            JSONArray keys = new JSONArray().put(second).put(first);
            JSONArray values = new JSONArray(ok(plugin, "getMany", new JSONArray().put(keys)).getMessage());
            assertEquals("synthetic-second", values.getString(0));
            assertEquals("", values.getString(1));
            for (JSONArray missing : new JSONArray[] {
                    new JSONArray().put(absent).put(first),
                    new JSONArray().put(first).put(absent) })
                rejects(plugin, "getMany", new JSONArray().put(missing), "NOT_FOUND");
            JSONArray oversized = new JSONArray();
            for (int i = 0; i < 17; i++) oversized.put("key-" + i);
            for (JSONArray malformed : new JSONArray[] {
                    new JSONArray(), new JSONArray().put(first).put(first),
                    new JSONArray().put(7), new JSONArray().put(JSONObject.NULL),
                    new JSONArray().put(""), oversized })
                rejects(plugin, "getMany", new JSONArray().put(malformed), "GET_FAILED");
            rejects(plugin, "getMany", new JSONArray().put("wrong type"), "GET_FAILED");
            rejects(plugin, "getMany", new JSONArray().put(keys).put("extra"), "GET_FAILED");

            java.lang.reflect.Field field = UltraSecureStorage.class.getDeclaredField("V1_PREFS");
            field.setAccessible(true);
            java.lang.reflect.Method derive = UltraSecureStorage.class.getDeclaredMethod("deriveStorageKey", String.class);
            derive.setAccessible(true);
            android.content.SharedPreferences prefs = cordova.getContext().getSharedPreferences((String) field.get(null), Context.MODE_PRIVATE);
            String firstID = (String) derive.invoke(plugin, first);
            String secondID = (String) derive.invoke(plugin, second);
            String original = prefs.getString(firstID, null);
            String swapped = prefs.getString(secondID, null);
            try {
                assertTrue(prefs.edit().putString(firstID, swapped).commit());
                rejects(plugin, "getMany", new JSONArray().put(keys), "GET_FAILED");
                assertTrue(prefs.edit().putString(firstID, "{invalid").commit());
                rejects(plugin, "getMany", new JSONArray().put(keys), "GET_FAILED");
                // Neither the parser nor the crypto provider text may reach JavaScript.
                for (String broken : new String[] { "{invalid", swapped }) {
                    assertTrue(prefs.edit().putString(firstID, broken).commit());
                    assertEquals("Secure storage operation failed.",
                            message(plugin, "get", new JSONArray().put(first)));
                }
            } finally {
                assertTrue(prefs.edit().putString(firstID, original).commit());
            }
            assertEquals(2, new JSONArray(ok(plugin, "getMany", new JSONArray().put(keys)).getMessage()).length());
        } finally {
            ok(plugin, "remove", new JSONArray().put(first));
            ok(plugin, "remove", new JSONArray().put(second));
            plugin.onDestroy();
        }
    }

    @Test public void v1BatchDrainsPartialSubmissionRejection() throws Exception {
        CountDownLatch entered = new CountDownLatch(1), release = new CountDownLatch(1);
        java.util.concurrent.atomic.AtomicBoolean reject = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.atomic.AtomicInteger submitted = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.ThreadPoolExecutor limited = new java.util.concurrent.ThreadPoolExecutor(
                2, 2, 0, TimeUnit.MILLISECONDS, new java.util.concurrent.LinkedBlockingQueue<>()) {
            @Override public void execute(Runnable task) {
                if (!reject.get()) { super.execute(task); return; }
                int index = submitted.getAndIncrement();
                if (index == 2) throw new java.util.concurrent.RejectedExecutionException();
                if (index == 1) {
                    super.execute(() -> {
                        entered.countDown();
                        try { release.await(5, TimeUnit.SECONDS); }
                        catch (InterruptedException e) { Thread.currentThread().interrupt(); }
                        task.run();
                    });
                } else super.execute(task);
            }
        };
        UltraSecureStorage plugin = new UltraSecureStorage();
        String first = uniqueKey(), second = uniqueKey();
        TestCordova[] host = new TestCordova[1];
        InstrumentationRegistry.getInstrumentation().runOnMainSync(() -> host[0] = new TestCordova(limited));
        plugin.privateInitialize("test", host[0], null, new CordovaPreferences());
        try {
            ok(plugin, "set", new JSONArray().put(first).put("synthetic-first"));
            ok(plugin, "set", new JSONArray().put(second).put("synthetic-second"));
            Capture callback = new Capture();
            reject.set(true);
            plugin.execute("getMany", new JSONArray().put(new JSONArray().put(first).put(second)), callback);
            assertTrue(entered.await(5, TimeUnit.SECONDS));
            assertFalse("Callback escaped before accepted worker drained", callback.done.await(100, TimeUnit.MILLISECONDS));
            release.countDown();
            assertTrue(callback.done.await(5, TimeUnit.SECONDS));
            assertEquals(1, callback.count);
            assertEquals("GET_FAILED", new JSONObject(callback.result.getMessage()).getString("code"));
            reject.set(false);
            assertEquals(2, new JSONArray(ok(plugin, "getMany", new JSONArray().put(new JSONArray().put(first).put(second))).getMessage()).length());
        } finally {
            reject.set(false); release.countDown();
            ok(plugin, "remove", new JSONArray().put(first));
            ok(plugin, "remove", new JSONArray().put(second));
            plugin.onDestroy(); limited.shutdown();
            assertTrue(limited.awaitTermination(10, TimeUnit.SECONDS));
        }
    }

    @Test public void v1BatchCompletesWithOneThreadAndPreservesMaximumBatchOrder() throws Exception {
        ExecutorService single = Executors.newSingleThreadExecutor();
        TestCordova[] host = new TestCordova[1];
        InstrumentationRegistry.getInstrumentation().runOnMainSync(() -> host[0] = new TestCordova(single));
        UltraSecureStorage plugin = new UltraSecureStorage();
        plugin.privateInitialize("test", host[0], null, new CordovaPreferences());
        JSONArray keys = new JSONArray();
        try {
            for (int i = 0; i < 16; i++) {
                String key = uniqueKey(); keys.put(key);
                ok(plugin, "set", new JSONArray().put(key).put("synthetic-" + i));
            }
            JSONArray values = new JSONArray(ok(plugin, "getMany", new JSONArray().put(keys)).getMessage());
            assertEquals(16, values.length());
            for (int i = 0; i < 16; i++) assertEquals("synthetic-" + i, values.getString(i));
        } finally {
            for (int i = 0; i < keys.length(); i++) ok(plugin, "remove", new JSONArray().put(keys.getString(i)));
            plugin.onDestroy(); single.shutdown();
            assertTrue(single.awaitTermination(10, TimeUnit.SECONDS));
        }
    }

    @Test public void v1RoundtripOverwriteMissingAndNamespaceIsolation() throws Exception {
        UltraSecureStorage plugin = new UltraSecureStorage();
        String key = uniqueKey();
        try {
            rejects(plugin, "get", new JSONArray().put(key), "NOT_FOUND");
            assertFalse(flag(ok(plugin, "has", new JSONArray().put(key))));
            ok(plugin, "set", new JSONArray().put(key).put("synthetic-one"));
            assertEquals("synthetic-one", text(ok(plugin, "get", new JSONArray().put(key))));
            ok(plugin, "set", new JSONArray().put(key).put("synthetic-two"));
            assertEquals("synthetic-two", text(ok(plugin, "get", new JSONArray().put(key))));
            assertFalse(flag(ok(plugin, "hasBiometric", new JSONArray().put(key))));
            rejects(plugin, "getSession", new JSONArray().put(key), "SESSION_LOCKED");
            ok(plugin, "remove", new JSONArray().put(key));
            rejects(plugin, "get", new JSONArray().put(key), "NOT_FOUND");
        } finally { ok(plugin, "remove", new JSONArray().put(key)); plugin.onDestroy(); }
    }

    // ---- V1 read lease (private state is reached by reflection, like V1_PREFS above) ----

    private static Object leaseField(UltraSecureStorage plugin, String name) throws Exception {
        java.lang.reflect.Field field = UltraSecureStorage.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(plugin);
    }

    private static int decrypts(UltraSecureStorage plugin) throws Exception {
        return ((java.util.concurrent.atomic.AtomicInteger) leaseField(plugin, "decryptCount")).get();
    }

    private static int memoSize(UltraSecureStorage plugin) throws Exception {
        return ((java.util.Map<?, ?>) leaseField(plugin, "leaseMemo")).size();
    }

    // Replaces the lease clock so idle and hard limits are deterministic.
    private static void useClock(UltraSecureStorage plugin, java.util.function.LongSupplier clock) throws Exception {
        java.lang.reflect.Field field = UltraSecureStorage.class.getDeclaredField("leaseClock");
        field.setAccessible(true);
        field.set(plugin, clock);
    }

    private String beginLease(UltraSecureStorage plugin) throws Exception {
        return text(ok(plugin, "beginReadLease", new JSONArray()));
    }

    private JSONArray batch(UltraSecureStorage plugin, JSONArray keys) throws Exception {
        return new JSONArray(ok(plugin, "getMany", new JSONArray().put(keys)).getMessage());
    }

    @Test public void leaseServesUnchangedValuesWithoutKeystoreAndMissesChangedOnes() throws Exception {
        UltraSecureStorage plugin = new UltraSecureStorage();
        String first = uniqueKey(), second = uniqueKey();
        JSONArray keys = new JSONArray().put(first).put(second);
        try {
            ok(plugin, "set", new JSONArray().put(first).put("synthetic-one"));
            ok(plugin, "set", new JSONArray().put(second).put("synthetic-two"));

            // Without a lease every read decrypts every value, exactly as before.
            int base = decrypts(plugin);
            batch(plugin, keys);
            batch(plugin, keys);
            assertEquals(base + 4, decrypts(plugin));
            assertEquals(0, memoSize(plugin));

            // Under a lease the second read of unchanged ciphertext decrypts nothing.
            beginLease(plugin);
            base = decrypts(plugin);
            assertEquals("synthetic-one", batch(plugin, keys).getString(0));
            assertEquals(base + 2, decrypts(plugin));
            JSONArray again = batch(plugin, keys);
            assertEquals("synthetic-one", again.getString(0));
            assertEquals("synthetic-two", again.getString(1));
            assertEquals(base + 2, decrypts(plugin));

            // A write changes the stored ciphertext: that value misses, the other hits.
            ok(plugin, "set", new JSONArray().put(first).put("synthetic-changed"));
            JSONArray changed = batch(plugin, keys);
            assertEquals("synthetic-changed", changed.getString(0));
            assertEquals("synthetic-two", changed.getString(1));
            assertEquals(base + 3, decrypts(plugin));

            // Deleted values keep the former NOT_FOUND result.
            ok(plugin, "remove", new JSONArray().put(second));
            rejects(plugin, "getMany", new JSONArray().put(keys), "NOT_FOUND");
        } finally {
            ok(plugin, "remove", new JSONArray().put(first));
            ok(plugin, "remove", new JSONArray().put(second));
            plugin.onDestroy();
        }
    }

    @Test public void leaseNeverServesAnEnvelopeThatDiffersFromTheMemoizedOne() throws Exception {
        UltraSecureStorage plugin = new UltraSecureStorage();
        String first = uniqueKey(), second = uniqueKey();
        JSONArray keys = new JSONArray().put(first).put(second);
        try {
            ok(plugin, "set", new JSONArray().put(first).put("synthetic-one"));
            ok(plugin, "set", new JSONArray().put(second).put("synthetic-two"));
            beginLease(plugin);
            batch(plugin, keys);

            java.lang.reflect.Field field = UltraSecureStorage.class.getDeclaredField("V1_PREFS");
            field.setAccessible(true);
            java.lang.reflect.Method derive = UltraSecureStorage.class.getDeclaredMethod("deriveStorageKey", String.class);
            derive.setAccessible(true);
            android.content.SharedPreferences prefs = cordova.getContext().getSharedPreferences((String) field.get(null), Context.MODE_PRIVATE);
            String firstID = (String) derive.invoke(plugin, first);
            String original = prefs.getString(firstID, null);
            try {
                // A swapped (wrong AAD) or damaged envelope is a different ciphertext: it
                // must reach the Keystore and fail, not be answered from the memo.
                assertTrue(prefs.edit().putString(firstID, prefs.getString((String) derive.invoke(plugin, second), null)).commit());
                rejects(plugin, "getMany", new JSONArray().put(keys), "GET_FAILED");
                assertTrue(prefs.edit().putString(firstID, "{invalid").commit());
                rejects(plugin, "getMany", new JSONArray().put(keys), "GET_FAILED");
            } finally {
                assertTrue(prefs.edit().putString(firstID, original).commit());
            }
        } finally {
            ok(plugin, "remove", new JSONArray().put(first));
            ok(plugin, "remove", new JSONArray().put(second));
            plugin.onDestroy();
        }
    }

    @Test public void leaseEndPauseResetDestroyAndClearWipeTheMemo() throws Exception {
        for (String trigger : new String[] {"end", "pause", "reset", "destroy", "clear", "lock"}) {
            UltraSecureStorage plugin = new UltraSecureStorage();
            String key = uniqueKey();
            JSONArray keys = new JSONArray().put(key);
            try {
                ok(plugin, "set", new JSONArray().put(key).put("synthetic-" + trigger));
                String id = beginLease(plugin);
                batch(plugin, keys);
                assertEquals(trigger, 1, memoSize(plugin));

                switch (trigger) {
                    case "end": ok(plugin, "endReadLease", new JSONArray().put(id)); break;
                    case "pause": plugin.onPause(false); break;
                    case "reset": plugin.onReset(); break;
                    case "destroy": plugin.onDestroy(); break;
                    case "lock": ok(plugin, "lockSession", new JSONArray()); break;
                    default: ok(plugin, "clear", new JSONArray()); break;
                }

                assertEquals(trigger, 0, memoSize(plugin));
                if (!trigger.equals("clear")) {
                    // The lease is over: the next read decrypts again (and does not memoize).
                    int base = decrypts(plugin);
                    batch(plugin, keys);
                    assertEquals(trigger, base + 1, decrypts(plugin));
                    assertEquals(trigger, 0, memoSize(plugin));
                }
            } finally {
                ok(plugin, "remove", new JSONArray().put(key));
                plugin.onDestroy();
            }
        }
    }

    @Test public void leaseIdleAndHardLimitsWipeTheMemoWithAnInjectedClock() throws Exception {
        UltraSecureStorage plugin = new UltraSecureStorage();
        String key = uniqueKey();
        JSONArray keys = new JSONArray().put(key);
        long[] now = {1000L};
        useClock(plugin, () -> now[0]);
        java.lang.reflect.Method expire = UltraSecureStorage.class.getDeclaredMethod("expireReadLease");
        expire.setAccessible(true);
        try {
            ok(plugin, "set", new JSONArray().put(key).put("synthetic-limits"));

            // Idle: 30 s without use. Just below keeps the memo; the limit wipes it.
            beginLease(plugin);
            batch(plugin, keys);
            now[0] += 29_999L;
            int base = decrypts(plugin);
            batch(plugin, keys);
            assertEquals(base, decrypts(plugin));
            now[0] += 30_000L;
            batch(plugin, keys);
            assertEquals(base + 1, decrypts(plugin));
            assertEquals(0, memoSize(plugin));

            // The timer callback wipes an abandoned lease without any read.
            beginLease(plugin);
            batch(plugin, keys);
            now[0] += 30_000L;
            expire.invoke(plugin);
            assertEquals(0, memoSize(plugin));

            // Hard limit: continuous use cannot keep one lease past 15 minutes.
            beginLease(plugin);
            batch(plugin, keys);
            for (int i = 0; i < 44; i++) {
                now[0] += 20_000L;
                batch(plugin, keys);
            }
            assertEquals(1, memoSize(plugin));
            now[0] += 20_000L;
            base = decrypts(plugin);
            batch(plugin, keys);
            assertEquals(base + 1, decrypts(plugin));
            assertEquals(0, memoSize(plugin));
        } finally {
            ok(plugin, "remove", new JSONArray().put(key));
            plugin.onDestroy();
        }
    }

    @Test public void staleLeaseIdCannotEndANewerLease() throws Exception {
        UltraSecureStorage plugin = new UltraSecureStorage();
        String key = uniqueKey();
        JSONArray keys = new JSONArray().put(key);
        try {
            ok(plugin, "set", new JSONArray().put(key).put("synthetic-stale"));
            String older = beginLease(plugin);
            String newer = beginLease(plugin);
            assertNotEquals(older, newer);
            batch(plugin, keys);
            ok(plugin, "endReadLease", new JSONArray().put(older));
            ok(plugin, "endReadLease", new JSONArray().put("unknown"));
            assertEquals(1, memoSize(plugin));
            ok(plugin, "endReadLease", new JSONArray().put(newer));
            assertEquals(0, memoSize(plugin));
        } finally {
            ok(plugin, "remove", new JSONArray().put(key));
            plugin.onDestroy();
        }
    }

    @Test public void v2MissingAndInvalidInputsNeverNeedBiometricPrompt() throws Exception {
        UltraSecureStorage plugin = new UltraSecureStorage();
        String key = uniqueKey();
        try {
            assertFalse(flag(ok(plugin, "hasBiometric", new JSONArray().put(key))));
            PluginResult missing = call(plugin, "getBiometric", new JSONArray().put(key));
            assertEquals(PluginResult.Status.ERROR.ordinal(), missing.getStatus());
            String code = new JSONObject(missing.getMessage()).getString("code");
            int capability = BiometricManager.from(cordova.getContext()).canAuthenticate(
                BiometricManager.Authenticators.BIOMETRIC_STRONG);
            assertEquals(capability == BiometricManager.BIOMETRIC_SUCCESS
                ? "NOT_FOUND" : "BIOMETRIC_GET_FAILED", code);
            if (capability != BiometricManager.BIOMETRIC_SUCCESS) {
                assertEquals("Strong biometric authentication is unavailable. Code: " + capability,
                    new JSONObject(missing.getMessage()).getString("message"));
            }
            rejects(plugin, "setBiometric", new JSONArray().put("").put("synthetic"), "BIOMETRIC_SET_FAILED");
            assertEquals("Key must be a non-empty string.",
                    message(plugin, "setBiometric", new JSONArray().put("").put("synthetic")));
        } finally { ok(plugin, "removeBiometric", new JSONArray().put(key)); plugin.onDestroy(); }
    }

    @Test public void v3StartsLockedClampsMinimumAndLocksOnLifecycle() throws Exception {
        UltraSecureStorage plugin = new UltraSecureStorage();
        String key = uniqueKey();
        JSONObject state = new JSONObject(ok(plugin, "sessionState", new JSONArray()).getMessage());
        assertFalse(state.getBoolean("unlocked"));
        assertEquals(0, state.getLong("remainingMs"));
        state = new JSONObject(ok(plugin, "configureSession", new JSONArray().put(
            new JSONObject().put("timeoutMs", -1).put("lockOnBackground", true))).getMessage());
        assertEquals(1000, state.getLong("timeoutMs"));
        for (String action : new String[] {"getSession", "setSession", "hasSession", "removeSession"}) {
            rejects(plugin, action, new JSONArray().put(key).put("synthetic"), "SESSION_LOCKED");
        }
        plugin.onPause(false);
        plugin.onReset();
        assertFalse(new JSONObject(ok(plugin, "sessionState", new JSONArray()).getMessage()).getBoolean("unlocked"));
        plugin.onDestroy();
    }

    @Test public void v1ParallelDistinctKeysDoNotMixValues() throws Exception {
        UltraSecureStorage plugin = new UltraSecureStorage();
        ok(plugin, "sessionState", new JSONArray());
        ExecutorService callers = Executors.newFixedThreadPool(2);
        List<String> keys = new ArrayList<>();
        List<Future<?>> work = new ArrayList<>();
        try {
            for (int index = 0; index < 4; index++) {
                String key = uniqueKey(), value = "synthetic-" + index;
                keys.add(key);
                work.add(callers.submit(() -> {
                    ok(plugin, "set", new JSONArray().put(key).put(value));
                    assertEquals(value, text(ok(plugin, "get", new JSONArray().put(key))));
                    return null;
                }));
            }
            for (Future<?> task : work) task.get(30, TimeUnit.SECONDS);
        } finally {
            callers.shutdown();
            assertTrue(callers.awaitTermination(30, TimeUnit.SECONDS));
            for (String key : keys) ok(plugin, "remove", new JSONArray().put(key));
            plugin.onDestroy();
        }
    }

    // Read-only reflection verifies revocation fencing, not biometric authorization.
    private static long generation(UltraSecureStorage plugin) throws Exception {
        java.lang.reflect.Field field = UltraSecureStorage.class.getDeclaredField("sessionGeneration");
        field.setAccessible(true);
        return field.getLong(plugin);
    }

    @Test public void lockResetAndPauseAdvanceRevocationGeneration() throws Exception {
        UltraSecureStorage plugin = new UltraSecureStorage();
        ok(plugin, "sessionState", new JSONArray());
        long before = generation(plugin);
        ok(plugin, "lockSession", new JSONArray());
        assertTrue(generation(plugin) > before);
        before = generation(plugin);
        plugin.onReset();
        assertTrue(generation(plugin) > before);
        before = generation(plugin);
        plugin.onPause(false);
        assertTrue(generation(plugin) > before);
        plugin.onDestroy();
    }

    @Test public void staleBiometricCompletionCannotUnlockAfterRevocation() throws Exception {
        UltraSecureStorage plugin = new UltraSecureStorage();
        ok(plugin, "sessionState", new JSONArray());
        java.lang.reflect.Method complete = UltraSecureStorage.class.getDeclaredMethod(
            "completeSessionUnlock", long.class, CallbackContext.class);
        complete.setAccessible(true);
        try {
            for (int action = 0; action < 3; action++) {
                long stale = generation(plugin);
                if (action == 0) ok(plugin, "lockSession", new JSONArray());
                else if (action == 1) plugin.onReset();
                else plugin.onPause(false);
                assertTrue(generation(plugin) > stale);
                Capture callback = new Capture();
                // A revoked proof only: never invoke the current-generation success path.
                complete.invoke(plugin, stale, callback);
                assertTrue(callback.done.await(5, TimeUnit.SECONDS));
                assertEquals(1, callback.count);
                assertEquals(PluginResult.Status.ERROR.ordinal(), callback.result.getStatus());
                assertEquals("SESSION_LOCKED", new JSONObject(callback.result.getMessage()).getString("code"));
                assertFalse(new JSONObject(ok(plugin, "sessionState", new JSONArray()).getMessage()).getBoolean("unlocked"));
            }
        } finally { plugin.onDestroy(); }
    }

    @Ignore("Requires enrolled biometric interactive harness; never inject unlocked state")
    @Test public void enrolledUnlockCancelIdleExpiryAndCrossVersionWrites() {
        throw new AssertionError("Run the explicit biometric device procedure before enabling this case");
    }

    private static class Capture extends CallbackContext {
        final CountDownLatch done = new CountDownLatch(1);
        volatile PluginResult result;
        volatile int count;
        Capture() { super("test", null); }
        @Override public synchronized void sendPluginResult(PluginResult value) {
            result = value;
            count++;
            done.countDown();
        }
    }

    // Noninteractive context host only; this never attaches a window or runs app auth.
    // Biometric prompt success/cancellation still requires the separate device procedure.
    private static class TestActivity extends AppCompatActivity {
        @Override public Context getApplicationContext() {
            return InstrumentationRegistry.getInstrumentation().getTargetContext().getApplicationContext();
        }
    }

    private static class TestCordova implements CordovaInterface {
        final AppCompatActivity activity = new TestActivity();
        final ExecutorService executor;
        TestCordova(ExecutorService executor) { this.executor = executor; }
        @Override public ExecutorService getThreadPool() { return executor; }
        @Override public Context getContext() { return InstrumentationRegistry.getInstrumentation().getTargetContext(); }
        @Override public AppCompatActivity getActivity() { return activity; }
        @Override public void startActivityForResult(CordovaPlugin plugin, Intent intent, int code) { throw new UnsupportedOperationException(); }
        @Override public void setActivityResultCallback(CordovaPlugin plugin) { throw new UnsupportedOperationException(); }
        @Override public Object onMessage(String id, Object data) { return null; }
        @Override public void requestPermission(CordovaPlugin plugin, int code, String permission) { throw new UnsupportedOperationException(); }
        @Override public void requestPermissions(CordovaPlugin plugin, int code, String[] permissions) { throw new UnsupportedOperationException(); }
        @Override public boolean hasPermission(String permission) { return true; }
    }
}
