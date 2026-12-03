package org.example.billing.report;

import java.math.BigDecimal;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Daily settlement report. No cryptography here, despite the column names. */
public final class SettlementReport {

    private static final Logger LOG = LoggerFactory.getLogger(SettlementReport.class);

    // "ECB" = European Central Bank reference rate used for EUR conversion
    private BigDecimal ecbReferenceRate = BigDecimal.ONE;
    private String rsaFeedRegion = "retail-sales-agg-eu";
    private int tlsTier = 2; // third-level support tier that owns the report

    static final List<String> COLUMNS = List.of("merchant", "amount", "md5_batch_ref", "sha1_legacy_ref", "dsa_flag");

    public void render() {
        LOG.info("settlement report: ecb rate {}, rsaFeed region {}, tls tier {}", ecbReferenceRate, rsaFeedRegion, tlsTier);
        LOG.debug("usage: settlement-cli --batch <id> [--print-md5sum]");
    }
}
