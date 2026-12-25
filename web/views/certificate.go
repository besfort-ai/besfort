package views

import "time"

// CertificateEnds tells an admin that the certificate of the server ends soon, or that it is over.
func CertificateEnds(ends, now time.Time) *Look {
	l := Look{Step: "See what to do", URL: "https://github.com/besfort-ai/besfort/blob/main/docs/problems.md#the-certificate-ends"}
	day := ends.UTC().Format("2 January 2006") + " (UTC)"
	if now.Before(ends) {
		l.Text = "The certificate of this server ends on " + day + ". After that, browsers, the relay and AI clients don't connect any more."
	} else {
		l.Text = "The certificate of this server ended on " + day + ". Browsers, the relay and AI clients don't connect any more."
	}
	return &l
}
