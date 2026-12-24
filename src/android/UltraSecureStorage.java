package com.transferchain.securestorage;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import androidx.annotation.NonNull;
import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.fragment.app.FragmentActivity;

import org.apache.cordova.CallbackContext;
import org.apache.cordova.CordovaPlugin;
import org.apache.cordova.PluginResult;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.function.LongSupplier;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public class UltraSecureStorage extends CordovaPlugin {

    private static final String ANDROID_KEY_STORE = "AndroidKeyStore";
    private static final String CIPHER_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final int MAX_KEY_LENGTH = 1024;
    private static final int MAX_VALUE_BYTES = 64 * 1024;

    // V1
    private static final String V1_PREFS = "transferchain_secure_storage_v1";
    private static final String V1_ALIAS = "transferchain_secure_storage_master_key_v1";

    // V2
    private static final String V2_PREFS = "transferchain_secure_storage_biometric_v2";
    private static final String V2_ALIAS = "transferchain_secure_storage_biometric_key_v2";

    // V3
    private static final String V3_PREFS = "transferchain_secure_storage_session_v3";
    private static final String V3_ALIAS = "transferchain_secure_storage_session_key_v3";

    private final SecureRandom secureRandom = new SecureRandom();

    // ATOMIC PROMPT ADMISSION
    // compareAndSet combines checking and claiming the interactive prompt slot.
    // A plain check followed by assignment would allow two callers to both pass.
    // Terminal prompt paths release the slot; merely returning from the scheduling
    // method is too early because the UI operation is still pending.
    // This guard protects prompt admission, not the whole database or KDF execution.
    // Independent KDF jobs follow a different concurrency policy.
    private final AtomicBoolean biometricBusy = new AtomicBoolean(false);

    // V3 session state is memory-only by design.
    // VISIBILITY IS NOT TRANSACTIONAL STATE
    // volatile makes individual field updates visible between lifecycle and worker
    // threads. long stores monotonic milliseconds without int-sized uptime overflow.
    // The authorization state is memory-only so plugin restart begins locked.
    // However, checking several volatile fields and updating the idle clock is not
    // one atomic transaction. These fields are not a lock or a general guarantee
    // against compound state races. New transitions need explicit coordination.
    // A background lock does not retroactively cancel an operation already started.
    private volatile boolean sessionUnlocked = false;
    private volatile long sessionLastActivityElapsedMs = 0L;
    private volatile long sessionTimeoutMs = 5 * 60 * 1000L;
    private volatile boolean sessionLockOnBackground = true;
    private long sessionGeneration = 0L;

    // V1 READ LEASE (replay-only memo of decrypted V1 values)
    // The only plaintext this plugin ever retains. It exists solely while the
    // application has explicitly opened a lease (beginReadLease) around restore or
    // sync replay, so a hardware Keystore decrypt is not repeated for every read of
    // an unchanged value. Each entry is keyed by the V1 storage key and holds the
    // EXACT stored envelope it was decrypted from: a write, a tampered or any other
    // changed envelope no longer matches and is decrypted again. Plaintext is kept
    // as a byte[] (never a String) so it can be zero-filled. All fields below are
    // guarded by leaseLock; never take another monitor (e.g. this) while holding it.
    private static final long LEASE_IDLE_MS = 30 * 1000L;
    private static final long LEASE_HARD_LIMIT_MS = 15 * 60 * 1000L;
    private static final int LEASE_MAX_ENTRIES = 16;

    private static final class LeaseEntry {
        final String envelope;
        final byte[] plaintext;

        LeaseEntry(String envelope, byte[] plaintext) {
            this.envelope = envelope;
            this.plaintext = plaintext;
        }
    }

    private final Object leaseLock = new Object();
    private final HashMap<String, LeaseEntry> leaseMemo = new HashMap<>();
    private String leaseId = null;
    private long leaseStartedMs = 0L;
    private long leaseLastUseMs = 0L;
    // Monotonic clock; a field so tests can drive the idle and hard limits.
    private LongSupplier leaseClock = SystemClock::elapsedRealtime;
    private Handler leaseHandler = null;
    // Counts completed AES-GCM decrypts so tests can prove the memo avoids them.
    private final AtomicInteger decryptCount = new AtomicInteger();

    @Override
    protected void pluginInitialize() {
        lockSessionInternal();
    }

    @Override
    public void onPause(boolean multitasking) {
        // The lease never survives backgrounding, whatever the V3 policy says.
        wipeReadLease();
        if (sessionLockOnBackground) {
            lockSessionInternal();
        }
    }

    @Override
    public void onReset() {
        wipeReadLease();
        lockSessionInternal();
    }

    @Override
    public void onDestroy() {
        wipeReadLease();
        lockSessionInternal();
    }

    @Override
    // Preserve the V1/V2/V3 boundaries when dispatching actions. V2 binds its
    // cipher to a biometric prompt; V3 also checks the application session state.
    public boolean execute(String action, JSONArray args, CallbackContext callbackContext)
            throws JSONException {

        switch (action) {
            // V1
            case "set":
                runWorker(() -> handleSet(V1_PREFS, V1_ALIAS, args, callbackContext));
                return true;
            case "get":
                runWorker(() -> handleGet(V1_PREFS, V1_ALIAS, args, callbackContext));
                return true;
            case "getMany":
                runWorker(() -> handleGetMany(args, callbackContext));
                return true;
            case "remove":
                runWorker(() -> handleRemove(V1_PREFS, args, callbackContext));
                return true;
            case "clear":
                runWorker(() -> handleClear(V1_PREFS, callbackContext));
                return true;
            case "has":
                runWorker(() -> handleHas(V1_PREFS, args, callbackContext));
                return true;
            case "beginReadLease":
                callbackContext.success(beginReadLease());
                return true;
            case "endReadLease":
                endReadLease(args.optString(0, null));
                callbackContext.success();
                return true;

            // V2
            case "biometricStatus":
                handleBiometricStatus(callbackContext);
                return true;
            case "setBiometric":
                handleSetBiometric(args, callbackContext);
                return true;
            case "getBiometric":
                handleGetBiometric(args, callbackContext);
                return true;
            case "removeBiometric":
                runWorker(() -> handleRemove(V2_PREFS, args, callbackContext));
                return true;
            case "clearBiometric":
                runWorker(() -> handleClearBiometric(callbackContext));
                return true;
            case "hasBiometric":
                runWorker(() -> handleHas(V2_PREFS, args, callbackContext));
                return true;

            // V3
            case "configureSession":
                handleConfigureSession(args, callbackContext);
                return true;
            case "unlockSession":
                handleUnlockSession(args, callbackContext);
                return true;
            case "lockSession":
                lockSessionInternal();
                sendSessionState(callbackContext);
                return true;
            case "sessionState":
                sendSessionState(callbackContext);
                return true;
            case "setSession":
                runWorker(() -> handleSessionSet(args, callbackContext));
                return true;
            case "getSession":
                runWorker(() -> handleSessionGet(args, callbackContext));
                return true;
            case "removeSession":
                runWorker(() -> handleSessionRemove(args, callbackContext));
                return true;
            case "clearSession":
                runWorker(() -> handleSessionClear(callbackContext));
                return true;
            case "hasSession":
                runWorker(() -> handleSessionHas(args, callbackContext));
                return true;

            default:
                return false;
        }
    }

    // ---------------------------------------------------------------------
    // V1 generic encrypted storage
    // ---------------------------------------------------------------------

    private void handleSet(String prefsName, String alias, JSONArray args, CallbackContext cb) {
        NativeMutationObserver.Mutation mutation = null;
        try {
            String key = args.getString(0);
            if (V1_PREFS.equals(prefsName)) mutation = NativeMutationObserver.begin(key);
            String value = args.getString(1);

            validateKey(key);
            validateValue(value);

            // RECORD IDENTITY AND ENCRYPTED PAYLOAD
            // The logical key is converted to the persistent storage identifier. Encryption
            // binds its payload to that identifier as GCM AAD, so moving ciphertext to another
            // record name does not create a valid value for that record.
            //
            // The identifier is deterministic so reads can locate the record again; hashing
            // an identifier is not encryption of the identifier or a password KDF. The value
            // is protected separately by a Keystore-backed AES key and a fresh GCM IV.
            String storageKey = deriveStorageKey(key);
            String encrypted = encrypt(alias, storageKey, value, false);

            // Persist the encrypted envelope, never the plaintext value. commit provides
            // a success result, so JS is acknowledged only after persistence succeeds.
            boolean ok = getPreferences(prefsName).edit()
                    .putString(storageKey, encrypted)
                    .commit();

            // A rewritten value must never be served from the lease memo.
            if (V1_PREFS.equals(prefsName)) invalidateReadLease(storageKey);

            if (!ok) {
                sendError(cb, "WRITE_FAILED", "Encrypted value could not be persisted.");
                return;
            }

            cb.success();
        } catch (Exception e) {
            sendException(cb, "SET_FAILED", e);
        } finally {
            if (mutation != null) mutation.close();
        }
    }

    private void handleGet(String prefsName, String alias, JSONArray args, CallbackContext cb) {
        try {
            String key = args.getString(0);

            validateKey(key);
            String storageKey = deriveStorageKey(key);
            String encrypted = getPreferences(prefsName).getString(storageKey, null);

            if (encrypted == null) {
                sendError(cb, "NOT_FOUND", "Key does not exists!");
                return;
            }

            cb.success(decrypt(alias, storageKey, encrypted, false));
        } catch (Exception e) {
            sendException(cb, "GET_FAILED", e);
        }
    }

    private void handleGetMany(JSONArray args, CallbackContext cb) {
        boolean handedOff = false;
        try {
            if (args.length() != 1) throw new PluginFailure("Invalid batch arguments.");
            JSONArray keys = args.getJSONArray(0);
            int count = keys.length();
            if (count < 1 || count > 16) throw new PluginFailure("Invalid batch size.");
            String[] storageKeys = new String[count];
            String[] encrypted = new String[count];
            HashSet<String> unique = new HashSet<>();
            for (int i = 0; i < count; i++) {
                Object candidate = keys.get(i);
                if (!(candidate instanceof String)) throw new PluginFailure("Invalid batch key.");
                String key = (String) candidate;
                validateKey(key);
                if (!unique.add(key)) throw new PluginFailure("Duplicate batch key.");
                storageKeys[i] = deriveStorageKey(key);
            }
            SharedPreferences preferences = getPreferences(V1_PREFS);
            for (int i = 0; i < count; i++) {
                encrypted[i] = preferences.getString(storageKeys[i], null);
                if (encrypted[i] == null) {
                    sendError(cb, "NOT_FOUND", "Key does not exists!");
                    return;
                }
                if (encrypted[i].length() > MAX_VALUE_BYTES * 2 + 4096)
                    throw new PluginFailure("Invalid stored batch value.");
            }
            // Under an active lease, values whose stored envelope is byte-identical
            // to the memoized one skip the Keystore; a miss decrypts as before.
            String token = currentReadLeaseId();
            String[] decoded = new String[count];
            int missing = leaseLookup(token, storageKeys, encrypted, decoded);
            if (missing == 0) {
                JSONArray values = new JSONArray();
                for (String value : decoded) values.put(value);
                cb.success(values);
                Arrays.fill(decoded, null);
                return;
            }
            // Resolve once per operation, never retain a handle across batches.
            SecretKey key = getOrCreateKey(V1_ALIAS, false);
            handedOff = true;
            decryptMany(storageKeys, encrypted, key, cb, token, decoded, missing);
        } catch (Exception e) {
            if (!handedOff) sendException(cb, "GET_FAILED", e);
        }
    }

    // decoded arrives pre-filled for lease hits; only null positions are decrypted.
    private void decryptMany(String[] storageKeys, String[] encrypted, SecretKey key,
                             CallbackContext cb, String token, String[] decoded, int missing) {
        int lanes = Math.min(5, missing);
        AtomicInteger remaining = new AtomicInteger(lanes);
        AtomicInteger cursor = new AtomicInteger();
        AtomicBoolean failed = new AtomicBoolean();
        AtomicBoolean published = new AtomicBoolean();
        Runnable finish = () -> {
            if (!published.compareAndSet(false, true)) return;
            try {
                if (failed.get()) {
                    sendError(cb, "GET_FAILED", "Secure storage batch read failed.");
                } else {
                    JSONArray values = new JSONArray();
                    for (String value : decoded) values.put(value);
                    // PluginResult serializes JSONArray synchronously before return.
                    cb.success(values);
                }
            } finally {
                Arrays.fill(decoded, null);
                Arrays.fill(encrypted, null);
                Arrays.fill(storageKeys, null);
            }
        };
        Runnable worker = () -> {
            try {
                while (!failed.get()) {
                    int index = cursor.getAndIncrement();
                    if (index >= storageKeys.length) break;
                    if (decoded[index] != null) continue;
                    decoded[index] = decryptAndMemoize(token, storageKeys[index], encrypted[index], key);
                }
            } catch (Exception e) {
                failed.set(true);
            } finally {
                if (remaining.decrementAndGet() == 0) finish.run();
            }
        };
        // Never block this parent on the shared pool: even a two-thread host must drain.
        for (int i = 0; i < lanes; i++) {
            try {
                cordova.getThreadPool().execute(worker);
            } catch (RuntimeException e) {
                failed.set(true);
                if (remaining.addAndGet(-(lanes - i)) == 0) finish.run();
                break;
            }
        }
    }

    private void handleRemove(String prefsName, JSONArray args, CallbackContext cb) {
        NativeMutationObserver.Mutation mutation = null;
        try {
            String key = args.getString(0);
            if (V1_PREFS.equals(prefsName)) mutation = NativeMutationObserver.begin(key);

            validateKey(key);
            String storageKey = deriveStorageKey(key);
            boolean ok = getPreferences(prefsName).edit()
                    .remove(storageKey)
                    .commit();

            if (V1_PREFS.equals(prefsName)) invalidateReadLease(storageKey);

            if (!ok) {
                sendError(cb, "REMOVE_FAILED", "Value could not be removed.");
                return;
            }

            cb.success();
        } catch (Exception e) {
            sendException(cb, "REMOVE_FAILED", e);
        } finally {
            if (mutation != null) mutation.close();
        }
    }

    private void handleClear(String prefsName, CallbackContext cb) {
        NativeMutationObserver.Mutation mutation = null;
        try {
            if (V1_PREFS.equals(prefsName)) mutation = NativeMutationObserver.begin(null);
            boolean ok = getPreferences(prefsName).edit().clear().commit();

            if (V1_PREFS.equals(prefsName)) wipeReadLeaseMemo();

            if (!ok) {
                sendError(cb, "CLEAR_FAILED", "Secure storage could not be cleared.");
                return;
            }

            cb.success();
        } catch (Exception e) {
            sendException(cb, "CLEAR_FAILED", e);
        } finally {
            if (mutation != null) mutation.close();
        }
    }

    private void handleHas(String prefsName, JSONArray args, CallbackContext cb) {
        try {
            String key = args.getString(0);

            validateKey(key);
            sendBoolean(cb, getPreferences(prefsName).contains(deriveStorageKey(key)));
        } catch (Exception e) {
            sendException(cb, "HAS_FAILED", e);
        }
    }

    // ---------------------------------------------------------------------
    // V1 read lease
    // ---------------------------------------------------------------------

    // Opens a lease and returns its id. A new lease replaces (and wipes) any
    // earlier one; the earlier holder's endReadLease then no longer matches.
    private String beginReadLease() {
        byte[] random = new byte[16];

        secureRandom.nextBytes(random);

        String id = Base64.encodeToString(
                random,
                Base64.NO_WRAP | Base64.URL_SAFE | Base64.NO_PADDING
        );

        synchronized (leaseLock) {
            wipeLeaseLocked();
            leaseId = id;
            leaseStartedMs = leaseClock.getAsLong();
            leaseLastUseMs = leaseStartedMs;
        }

        scheduleLeaseExpiry(LEASE_IDLE_MS);
        return id;
    }

    // Only the current lease id ends the lease; a stale or unknown id is a no-op.
    private void endReadLease(String id) {
        synchronized (leaseLock) {
            if (id != null && id.equals(leaseId)) wipeLeaseLocked();
        }
    }

    // Unconditional wipe: lease end, pause, reset, destroy and session lock.
    private void wipeReadLease() {
        synchronized (leaseLock) {
            wipeLeaseLocked();
        }
    }

    // Wipes entries but keeps a lease open (V1 clear); later reads simply decrypt.
    private void wipeReadLeaseMemo() {
        synchronized (leaseLock) {
            wipeMemoLocked();
        }
    }

    private void invalidateReadLease(String storageKey) {
        synchronized (leaseLock) {
            LeaseEntry entry = leaseMemo.remove(storageKey);

            if (entry != null) Arrays.fill(entry.plaintext, (byte) 0);
        }
    }

    private void wipeLeaseLocked() {
        leaseId = null;
        leaseStartedMs = 0L;
        leaseLastUseMs = 0L;
        wipeMemoLocked();
    }

    private void wipeMemoLocked() {
        for (LeaseEntry entry : leaseMemo.values()) Arrays.fill(entry.plaintext, (byte) 0);
        leaseMemo.clear();
    }

    // Applies the idle and hard limits; returns true while the lease is usable.
    private boolean leaseActiveLocked() {
        if (leaseId == null) return false;

        long now = leaseClock.getAsLong();

        if (now - leaseLastUseMs >= LEASE_IDLE_MS || now - leaseStartedMs >= LEASE_HARD_LIMIT_MS) {
            wipeLeaseLocked();
            return false;
        }

        return true;
    }

    private String currentReadLeaseId() {
        synchronized (leaseLock) {
            return leaseActiveLocked() ? leaseId : null;
        }
    }

    // Fills decoded[] for envelopes identical to the memoized ones and returns the
    // number of positions still to decrypt. A hit counts as lease activity.
    private int leaseLookup(String token, String[] storageKeys, String[] encrypted, String[] decoded) {
        int missing = storageKeys.length;

        if (token == null) return missing;

        synchronized (leaseLock) {
            if (!leaseActiveLocked() || !token.equals(leaseId)) return missing;

            for (int i = 0; i < storageKeys.length; i++) {
                LeaseEntry entry = leaseMemo.get(storageKeys[i]);

                if (entry != null && entry.envelope.equals(encrypted[i])) {
                    decoded[i] = new String(entry.plaintext, StandardCharsets.UTF_8);
                    missing--;
                }
            }

            leaseLastUseMs = leaseClock.getAsLong();
        }

        return missing;
    }

    // Decrypts through the Keystore and, while the lease that was current when the
    // batch started is still open, remembers the plaintext bytes for that envelope.
    private String decryptAndMemoize(String token, String storageKey, String envelope,
                                     SecretKey key) throws Exception {
        byte[] plaintext = decryptBytes(V1_ALIAS, storageKey, envelope, false, key);

        try {
            if (token != null) {
                synchronized (leaseLock) {
                    boolean room = leaseMemo.size() < LEASE_MAX_ENTRIES || leaseMemo.containsKey(storageKey);

                    if (room && leaseActiveLocked() && token.equals(leaseId)) {
                        LeaseEntry previous = leaseMemo.put(storageKey, new LeaseEntry(envelope, plaintext.clone()));

                        if (previous != null) Arrays.fill(previous.plaintext, (byte) 0);
                        leaseLastUseMs = leaseClock.getAsLong();
                    }
                }
            }

            return new String(plaintext, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    // A main-thread timer wipes an abandoned lease even when no read arrives; it
    // re-arms itself until the lease is gone. Reads also enforce the limits lazily.
    private void scheduleLeaseExpiry(long delayMs) {
        synchronized (leaseLock) {
            if (leaseHandler == null) leaseHandler = new Handler(Looper.getMainLooper());
            leaseHandler.removeCallbacksAndMessages(null);
            leaseHandler.postDelayed(this::expireReadLease, delayMs);
        }
    }

    private void expireReadLease() {
        long delay = -1L;

        synchronized (leaseLock) {
            if (leaseActiveLocked()) {
                long now = leaseClock.getAsLong();

                delay = Math.max(1L, Math.min(
                        LEASE_IDLE_MS - (now - leaseLastUseMs),
                        LEASE_HARD_LIMIT_MS - (now - leaseStartedMs)
                ));
            }
        }

        if (delay > 0L) scheduleLeaseExpiry(delay);
    }

    // ---------------------------------------------------------------------
    // V2 biometric-protected storage
    // ---------------------------------------------------------------------

    private void handleBiometricStatus(CallbackContext cb) {
        try {
            BiometricManager manager = BiometricManager.from(cordova.getContext());
            int result = manager.canAuthenticate(
                    BiometricManager.Authenticators.BIOMETRIC_STRONG
            );

            JSONObject json = new JSONObject();

            json.put("available", result == BiometricManager.BIOMETRIC_SUCCESS);
            json.put("strong", result == BiometricManager.BIOMETRIC_SUCCESS);
            json.put("type", "unknown");
            json.put("code", result);
            cb.success(json);
        } catch (Exception e) {
            sendException(cb, "BIOMETRIC_STATUS_FAILED", e);
        }
    }

    private void handleClearBiometric(CallbackContext cb) {
        try {
            boolean ok = getPreferences(V2_PREFS).edit().clear().commit();

            if (!ok) {
                sendError(cb, "CLEAR_FAILED",
                        "Biometric secure storage could not be cleared.");
                return;
            }

            KeyStore keyStore = KeyStore.getInstance(ANDROID_KEY_STORE);

            keyStore.load(null);

            if (keyStore.containsAlias(V2_ALIAS)) {
                keyStore.deleteEntry(V2_ALIAS);
            }

            cb.success();
        } catch (Exception e) {
            sendException(cb, "BIOMETRIC_CLEAR_FAILED", e);
        }
    }

    private void handleSetBiometric(JSONArray args, CallbackContext cb) {
        try {
            String key = args.getString(0);
            String value = args.getString(1);
            JSONObject prompt = args.optJSONObject(2);

            validateKey(key);
            validateValue(value);
            requireStrongBiometric(cb);

            final String storageKey = deriveStorageKey(key);
            final SecretKey secretKey = getOrCreateKey(V2_ALIAS, true);
            final Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);

            cipher.init(Cipher.ENCRYPT_MODE, secretKey, secureRandom);
            cipher.updateAAD(storageKey.getBytes(StandardCharsets.UTF_8));

            showBiometricPrompt(prompt, cipher, cb, authenticatedCipher -> {
                try {
                    byte[] ciphertext = encryptText(authenticatedCipher, value);

                    // PERSISTENT ENVELOPE VS CORDOVA BINARY TRANSPORT
                    // Base64 stores IV/ciphertext inside a string-backed JSON preference record;
                    // it is not encryption. The value is encrypted before persistence, and the key
                    // remains under its Keystore alias rather than inside the envelope.
                    // This storage encoding is separate from the crypto plugins' binary bridge.
                    // Malformed envelopes must fail rather than downgrade algorithms. Changing
                    // version/field encoding also requires accounting for already persisted records.
                    JSONObject payload = new JSONObject();

                    payload.put("v", 2);
                    payload.put("iv", Base64.encodeToString(
                            authenticatedCipher.getIV(), Base64.NO_WRAP));
                    payload.put("ct", Base64.encodeToString(
                            ciphertext, Base64.NO_WRAP));

                    boolean ok = getPreferences(V2_PREFS).edit()
                            .putString(storageKey, payload.toString())
                            .commit();

                    if (!ok) {
                        sendError(cb, "WRITE_FAILED",
                                "Biometric-protected value could not be persisted.");
                        return;
                    }

                    cb.success();
                } catch (Exception e) {
                    sendException(cb, "BIOMETRIC_SET_FAILED", e);
                }
            });
        } catch (KeyPermanentlyInvalidatedException e) {
            sendException(cb, "BIOMETRIC_KEY_INVALIDATED", e);
        } catch (Exception e) {
            sendException(cb, "BIOMETRIC_SET_FAILED", e);
        }
    }

    private void handleGetBiometric(JSONArray args, CallbackContext cb) {
        try {
            String key = args.getString(0);
            JSONObject prompt = args.optJSONObject(1);

            validateKey(key);
            requireStrongBiometric(cb);

            final String storageKey = deriveStorageKey(key);
            final String encrypted = getPreferences(V2_PREFS).getString(storageKey, null);

            if (encrypted == null) {
                sendError(cb, "NOT_FOUND", "Key does not exists!");
                return;
            }

            JSONObject payload = new JSONObject(encrypted);

            if (payload.getInt("v") != 2) {
                throw new PluginFailure("Unsupported biometric payload version.");
            }

            byte[] iv = Base64.decode(payload.getString("iv"), Base64.NO_WRAP);
            byte[] ciphertext = Base64.decode(payload.getString("ct"), Base64.NO_WRAP);

            SecretKey secretKey = getOrCreateKey(V2_ALIAS, true);
            Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);

            cipher.init(Cipher.DECRYPT_MODE, secretKey,
                    new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
            cipher.updateAAD(storageKey.getBytes(StandardCharsets.UTF_8));

            showBiometricPrompt(prompt, cipher, cb, authenticatedCipher -> {
                try {
                    byte[] plaintext = authenticatedCipher.doFinal(ciphertext);

                    try {
                        cb.success(new String(plaintext, StandardCharsets.UTF_8));
                    } finally {
                        Arrays.fill(plaintext, (byte) 0);
                    }
                } catch (Exception e) {
                    sendException(cb, "BIOMETRIC_GET_FAILED", e);
                }
            });
        } catch (KeyPermanentlyInvalidatedException e) {
            sendException(cb, "BIOMETRIC_KEY_INVALIDATED", e);
        } catch (Exception e) {
            sendException(cb, "BIOMETRIC_GET_FAILED", e);
        }
    }

    private void requireStrongBiometric(CallbackContext cb) throws Exception {
        int status = BiometricManager.from(cordova.getContext()).canAuthenticate(
                BiometricManager.Authenticators.BIOMETRIC_STRONG
        );

        if (status != BiometricManager.BIOMETRIC_SUCCESS) {
            throw new PluginFailure(
                    "Strong biometric authentication is unavailable. Code: " + status
            );
        }
    }

    private interface AuthenticatedCipherCallback {
        void run(Cipher cipher);
    }

    private void showBiometricPrompt(
            JSONObject options,
            Cipher cipher,
            CallbackContext cb,
            AuthenticatedCipherCallback onSuccess
    ) {
        // This guard prevents overlapping biometric prompts, not parallel KDF work.
        // Every terminal prompt path must release it so the user can try again.
        if (!biometricBusy.compareAndSet(false, true)) {
            sendError(cb, "BIOMETRIC_BUSY", "Another biometric operation is already active.");
            return;
        }

        // BIOMETRIC UI HANDOFF
        // The prompt must be created on the activity's UI thread. Its asynchronous result
        // continues the pending Cordova operation, so capture only the state needed for
        // that operation and ensure terminal callbacks release the biometric busy guard.
        //
        // A failed fingerprint attempt may leave the prompt open; it is not necessarily
        // a terminal authentication error. Success must use the CryptoObject returned
        // by the prompt, which ties authorization to the specific Keystore operation.
        cordova.getActivity().runOnUiThread(() -> {
            try {
                if (!(cordova.getActivity() instanceof FragmentActivity)) {
                    biometricBusy.set(false);
                    sendError(cb, "BIOMETRIC_HOST_UNSUPPORTED",
                            "Host activity must extend FragmentActivity/AppCompatActivity.");
                    return;
                }

                FragmentActivity activity = (FragmentActivity) cordova.getActivity();
                Executor executor = androidx.core.content.ContextCompat.getMainExecutor(activity);

                BiometricPrompt.AuthenticationCallback authCallback =
                        new BiometricPrompt.AuthenticationCallback() {
                            @Override
                            public void onAuthenticationSucceeded(
                                    @NonNull BiometricPrompt.AuthenticationResult result) {
                                biometricBusy.set(false);
                                BiometricPrompt.CryptoObject crypto = result.getCryptoObject();
                                if (crypto == null || crypto.getCipher() == null) {
                                    sendError(cb, "BIOMETRIC_CRYPTO_MISSING",
                                            "Biometric authentication returned no cipher.");
                                    return;
                                }

                                // Continue with the authenticated CryptoObject cipher. Creating a new cipher
                                // here would lose the operation authorized by the biometric prompt.
                                onSuccess.run(crypto.getCipher());
                            }

                            @Override
                            public void onAuthenticationError(
                                    int errorCode, @NonNull CharSequence errString) {
                                biometricBusy.set(false);
                                sendError(cb, "BIOMETRIC_AUTH_ERROR",
                                        errorCode + ": Biometric authentication failed.");
                            }

                            @Override
                            public void onAuthenticationFailed() {
                                // Non-terminal. Prompt remains active.
                            }
                        };

                BiometricPrompt biometricPrompt =
                        new BiometricPrompt(activity, executor, authCallback);

                String title = options != null
                        ? options.optString("title", "Unlock secure data")
                        : "Unlock secure data";
                String reason = options != null
                        ? options.optString("reason",
                        "Authenticate to access protected secure data")
                        : "Authenticate to access protected secure data";

                BiometricPrompt.PromptInfo promptInfo =
                        new BiometricPrompt.PromptInfo.Builder()
                                .setTitle(title)
                                .setSubtitle(reason)
                                .setAllowedAuthenticators(
                                        BiometricManager.Authenticators.BIOMETRIC_STRONG)
                                .setNegativeButtonText("Cancel")
                                .build();

                biometricPrompt.authenticate(
                        promptInfo,
                        new BiometricPrompt.CryptoObject(cipher)
                );
            } catch (Exception e) {
                biometricBusy.set(false);
                sendException(cb, "BIOMETRIC_PROMPT_FAILED", e);
            }
        });
    }

    private void showBiometricSessionPrompt(JSONObject options, CallbackContext cb) {
        final long generation;

        synchronized (this) {
            generation = sessionGeneration;
        }

        try {
            requireStrongBiometric(cb);

            SecretKey key = getOrCreateKey(V2_ALIAS, true);
            Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);

            cipher.init(Cipher.ENCRYPT_MODE, key, secureRandom);

            showBiometricPrompt(options, cipher, cb, authenticatedCipher -> {
                try {
                    // Cryptographic proof-of-use. Output is intentionally discarded.
                    byte[] challenge = new byte[32];

                    byte[] proof = null;

                    try {
                        secureRandom.nextBytes(challenge);
                        proof = authenticatedCipher.doFinal(challenge);
                    } finally {
                        java.util.Arrays.fill(challenge, (byte) 0);
                        if (proof != null) java.util.Arrays.fill(proof, (byte) 0);
                    }

                    completeSessionUnlock(generation, cb);
                } catch (Exception e) {
                    synchronized (this) {
                        if (generation == sessionGeneration) lockSessionInternal();
                    }

                    sendException(cb, "SESSION_UNLOCK_FAILED", e);
                }
            });
        } catch (Exception e) {
            synchronized (this) {
                if (generation == sessionGeneration) lockSessionInternal();
            }

            sendException(cb, "SESSION_UNLOCK_FAILED", e);
        }
    }

    // ---------------------------------------------------------------------
    // V3 native session lock
    // ---------------------------------------------------------------------

    private synchronized void completeSessionUnlock(long generation, CallbackContext cb) {
        // Only the authenticated callback reaches this private commit point.
        // Revocation and publication share a monitor so a stale proof cannot win.
        if (generation != sessionGeneration) {
            sendError(cb, "SESSION_LOCKED", "Secure session is locked.");
            return;
        }

        sessionUnlocked = true;
        touchSession();
        sendSessionState(cb);
    }

    private void handleConfigureSession(JSONArray args, CallbackContext cb) {
        try {
            JSONObject options = args.optJSONObject(0);

            if (options != null) {
                long timeout = options.optLong("timeoutMs", 5 * 60 * 1000L);

                sessionTimeoutMs = Math.max(1000L, timeout);
                sessionLockOnBackground = options.optBoolean("lockOnBackground", true);
            }

            sendSessionState(cb);
        } catch (Exception e) {
            sendException(cb, "SESSION_CONFIG_FAILED", e);
        }
    }

    private void handleUnlockSession(JSONArray args, CallbackContext cb) {
        JSONObject prompt = args.optJSONObject(0);

        showBiometricSessionPrompt(prompt, cb);
    }

    private void handleSessionSet(JSONArray args, CallbackContext cb) {
        if (!requireUnlockedSession(cb)) return;

        touchSession();
        handleSet(V3_PREFS, V3_ALIAS, args, cb);
    }

    private void handleSessionGet(JSONArray args, CallbackContext cb) {
        if (!requireUnlockedSession(cb)) return;

        touchSession();
        handleGet(V3_PREFS, V3_ALIAS, args, cb);
    }

    private void handleSessionRemove(JSONArray args, CallbackContext cb) {
        if (!requireUnlockedSession(cb)) return;

        touchSession();
        handleRemove(V3_PREFS, args, cb);
    }

    private void handleSessionClear(CallbackContext cb) {
        if (!requireUnlockedSession(cb)) return;

        touchSession();
        handleClear(V3_PREFS, cb);
    }

    private void handleSessionHas(JSONArray args, CallbackContext cb) {
        if (!requireUnlockedSession(cb)) return;

        touchSession();
        handleHas(V3_PREFS, args, cb);
    }

    private boolean requireUnlockedSession(CallbackContext cb) {
        if (!isSessionUnlockedInternal()) {
            lockSessionInternal();
            sendError(cb, "SESSION_LOCKED", "Secure session is locked.");
            return false;
        }

        return true;
    }

    // Measure idle time with monotonic elapsedRealtime. Wall-clock changes must
    // not extend the session lifetime.
    private boolean isSessionUnlockedInternal() {
        if (!sessionUnlocked) return false;

        long elapsed = SystemClock.elapsedRealtime() - sessionLastActivityElapsedMs;

        if (elapsed >= sessionTimeoutMs) {
            lockSessionInternal();
            return false;
        }

        return true;
    }

    private void touchSession() {
        sessionLastActivityElapsedMs = SystemClock.elapsedRealtime();
    }

    private synchronized void lockSessionInternal() {
        wipeReadLease();
        sessionGeneration++;
        sessionUnlocked = false;
        sessionLastActivityElapsedMs = 0L;
    }

    private void sendSessionState(CallbackContext cb) {
        try {
            boolean unlocked = isSessionUnlockedInternal();
            long remaining = 0L;

            if (unlocked) {
                long elapsed = SystemClock.elapsedRealtime() - sessionLastActivityElapsedMs;

                remaining = Math.max(0L, sessionTimeoutMs - elapsed);
            }

            JSONObject json = new JSONObject();

            json.put("unlocked", unlocked);
            json.put("timeoutMs", sessionTimeoutMs);
            json.put("lockOnBackground", sessionLockOnBackground);
            json.put("remainingMs", remaining);
            cb.success(json);
        } catch (Exception e) {
            sendException(cb, "SESSION_STATE_FAILED", e);
        }
    }

    // ---------------------------------------------------------------------
    // Crypto helpers
    // ---------------------------------------------------------------------

    // GCM generates a fresh IV; AAD binds the payload to storageKey. Moving an
    // encrypted payload to another key must not pass authentication.
    private String encrypt(String alias, String storageKey, String plaintext, boolean authRequired)
            throws Exception {
        SecretKey secretKey = getOrCreateKey(alias, authRequired);
        Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);

        cipher.init(Cipher.ENCRYPT_MODE, secretKey, secureRandom);
        cipher.updateAAD(storageKey.getBytes(StandardCharsets.UTF_8));

        byte[] ciphertext = encryptText(cipher, plaintext);

        JSONObject payload = new JSONObject();

        payload.put("v", 1);
        payload.put("iv", Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP));
        payload.put("ct", Base64.encodeToString(ciphertext, Base64.NO_WRAP));
        return payload.toString();
    }

    private String decrypt(String alias, String storageKey, String encrypted, boolean authRequired)
            throws Exception {
        return decrypt(alias, storageKey, encrypted, authRequired, null);
    }

    // The String stays until garbage collection; its byte copy does not have to.
    private static byte[] encryptText(Cipher cipher, String value) throws Exception {
        byte[] plaintext = value.getBytes(StandardCharsets.UTF_8);

        try {
            return cipher.doFinal(plaintext);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    private String decrypt(String alias, String storageKey, String encrypted, boolean authRequired,
                           SecretKey selectedKey) throws Exception {
        byte[] plaintext = decryptBytes(alias, storageKey, encrypted, authRequired, selectedKey);

        try {
            return new String(plaintext, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    // The caller owns the returned bytes and must zero them.
    private byte[] decryptBytes(String alias, String storageKey, String encrypted, boolean authRequired,
                                SecretKey selectedKey) throws Exception {
        JSONObject payload = new JSONObject(encrypted);

        if (payload.getInt("v") != 1) {
            throw new PluginFailure("Unsupported secure storage payload version.");
        }

        byte[] iv = Base64.decode(payload.getString("iv"), Base64.NO_WRAP);
        byte[] ciphertext = Base64.decode(payload.getString("ct"), Base64.NO_WRAP);

        Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);

        cipher.init(Cipher.DECRYPT_MODE,
                selectedKey != null ? selectedKey : getOrCreateKey(alias, authRequired),
                new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
        cipher.updateAAD(storageKey.getBytes(StandardCharsets.UTF_8));
        byte[] plaintext = null;
        boolean complete = false;
        try {
            plaintext = cipher.doFinal(ciphertext);
            decryptCount.incrementAndGet();
            if (plaintext.length > MAX_VALUE_BYTES)
                throw new PluginFailure("Stored value exceeds maximum supported length.");
            complete = true;
            return plaintext;
        } finally {
            if (!complete && plaintext != null) Arrays.fill(plaintext, (byte) 0);
        }
    }

    // Synchronize competing key creation for an alias. Keys remain in Keystore;
    // do not merge V2 per-operation authentication settings with V1/V3 policies.
    private synchronized SecretKey getOrCreateKey(String alias, boolean biometricRequired)
            throws Exception {
        KeyStore keyStore = KeyStore.getInstance(ANDROID_KEY_STORE);

        keyStore.load(null);

        if (!keyStore.containsAlias(alias)) {
            KeyGenerator generator = KeyGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_AES,
                    ANDROID_KEY_STORE
            );

            KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
            )
                    .setKeySize(256)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setRandomizedEncryptionRequired(true);

            if (biometricRequired) {
                builder.setUserAuthenticationRequired(true);

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    // A zero validity interval requires authentication for each key operation.
                    // Do not replace it with the V3 application-session idle timeout.
                    builder.setUserAuthenticationParameters(
                            0,
                            KeyProperties.AUTH_BIOMETRIC_STRONG
                    );
                } else {
                    builder.setUserAuthenticationValidityDurationSeconds(-1);
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                        builder.setInvalidatedByBiometricEnrollment(true);
                    }
                }
            }

            generator.init(builder.build(), secureRandom);
            generator.generateKey();
        }

        SecretKey key = (SecretKey) keyStore.getKey(alias, null);

        if (key == null) {
            throw new PluginFailure("Android Keystore key is unavailable.");
        }

        return key;
    }

    private SharedPreferences getPreferences(String name) {
        return cordova.getActivity()
                .getApplicationContext()
                .getSharedPreferences(name, Context.MODE_PRIVATE);
    }

    private String deriveStorageKey(String logicalKey) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");

        byte[] hash = digest.digest(logicalKey.getBytes(StandardCharsets.UTF_8));

        return Base64.encodeToString(
                hash,
                Base64.NO_WRAP | Base64.URL_SAFE | Base64.NO_PADDING
        );
    }

    private void validateKey(String key) {
        if (key == null || key.length() == 0) {
            throw new PluginFailure("Key must be a non-empty string.");
        }

        if (key.length() > MAX_KEY_LENGTH) {
            throw new PluginFailure("Key exceeds maximum supported length.");
        }
    }

    private void validateValue(String value) {
        if (value == null) {
            throw new PluginFailure("Value must not be null.");
        }

        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);

        Arrays.fill(bytes, (byte) 0);

        if (bytes.length > MAX_VALUE_BYTES) {
            throw new PluginFailure("Value exceeds 64 KiB secure storage limit.");
        }
    }

    private void runWorker(Runnable runnable) {
        cordova.getThreadPool().execute(runnable);
    }

    private void sendBoolean(CallbackContext cb, boolean value) {
        cb.sendPluginResult(new PluginResult(PluginResult.Status.OK, value));
    }

    // Provider and system messages can name keys, aliases or paths. Only text written
    // in this class may reach JavaScript.
    private void sendException(CallbackContext cb, String code, Exception e) {
        sendError(cb, code, e instanceof PluginFailure
                ? e.getMessage() : "Secure storage operation failed.");
    }

    private static final class PluginFailure extends RuntimeException {
        PluginFailure(String message) { super(message); }
    }

    private void sendError(CallbackContext cb, String code, String message) {
        JSONObject error = new JSONObject();

        try {
            error.put("code", code);
            error.put("message", message);
            cb.error(error);
        } catch (JSONException ignored) {
            cb.error(code + ": " + message);
        }
    }
}
