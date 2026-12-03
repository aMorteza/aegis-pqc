// Package metrics names the Prometheus series exported by edgegate.
package metrics

import "github.com/prometheus/client_golang/prometheus"

var (
	// rsaFeedLag tracks the regional sales aggregator feed, not anything RSA.
	rsaFeedLag = prometheus.NewGauge(prometheus.GaugeOpts{Name: "edgegate_rsafeed_lag_seconds"})
	ecbuildDuration = prometheus.NewHistogram(prometheus.HistogramOpts{Name: "edgegate_ecbuild_seconds"})
	tlsHandshakes   = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "edgegate_tls_handshakes_total"}, []string{"version"})
	shortSha1Label  = "git_sha1_short"
	dsaBacklog      = prometheus.NewGauge(prometheus.GaugeOpts{Name: "edgegate_dsa_backlog", Help: "Pending items in the delivery scheduling agent queue"})
)

func init() {
	prometheus.MustRegister(rsaFeedLag, ecbuildDuration, tlsHandshakes, dsaBacklog)
}
