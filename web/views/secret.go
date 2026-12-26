package views

import "time"

// SecretEnds tells an admin that the secret for the sign-in with Microsoft ends soon, or that its last day is over. The
// day is what somebody wrote into the settings, so it can be the one of an older secret.
func SecretEnds(last time.Time, over bool) *Look {
	l := Look{Step: "See how to renew it", URL: "https://github.com/besfort-ai/besfort/blob/main/docs/setup.md#renew-the-secret"}
	day := last.Format("2 January 2006")
	if over {
		l.Text = "The client secret for the sign-in with Microsoft ended on " + day + ", as the settings of this server say. Without a new one, nobody can sign in with Microsoft any more. Is there a new one already? Then its last day is missing in the settings."
	} else {
		l.Text = "The client secret for the sign-in with Microsoft ends on " + day + ". From then on, nobody can sign in with it."
	}
	return &l
}
