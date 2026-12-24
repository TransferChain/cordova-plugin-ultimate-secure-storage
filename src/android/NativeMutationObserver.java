package com.transferchain.securestorage;

/** Native-only metadata hook; no values, keys or authorization are exposed to JavaScript. */
public final class NativeMutationObserver {
    public interface Mutation extends AutoCloseable { @Override void close(); }
    public interface Listener { Mutation begin(String logicalKey); }
    private static final Mutation NONE = () -> { };
    private static Listener listener;

    private NativeMutationObserver() { }

    /** One process-owned observer; a later plugin instance cannot replace its fence. */
    public static synchronized void install(Listener candidate) {
        if (candidate == null || (listener != null && listener != candidate)) {
            throw new IllegalStateException("Native mutation observer already owned");
        }
        listener = candidate;
    }

    /** Caller closes after the write attempt and native cleanup, on both success and failure. */
    public static synchronized Mutation begin(String logicalKey) {
        if (listener == null) return NONE;
        Mutation mutation = listener.begin(logicalKey);
        if (mutation == null) throw new IllegalStateException("Native mutation fence required");
        return mutation;
    }
}
