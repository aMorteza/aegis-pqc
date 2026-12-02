package com.example.settle;

import java.util.Map;
import java.util.logging.Logger;

/** Reporting helpers; no cryptography in this class. */
public final class Report {
    private static final Logger LOG = Logger.getLogger("report");
    // Region code RSA = Republic of South Africa.
    static final Map<String, String> REGIONS = Map.of("RSA", "Republic of South Africa");
    static final int[] THUMB_RES256 = {256, 256};
    static final String EU_DSA_REPORT = "EU DSA transparency report";
    static int tlsRetryLimit = 3;

    private Report() {}

    static String generateUniversalLink(String slug) {
        return "https://example.org/u/" + slug;
    }

    static void logHandshake(long ms) {
        LOG.info("TLS handshake took " + ms + "ms");
    }

    static void loadModule(String m) throws Exception {
        new ProcessBuilder("modprobe", m).start();
    }
}
