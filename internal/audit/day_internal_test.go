package audit

import (
	"testing"
	"time"
	_ "time/tzdata"
)

// A day begins with its first moment, also where the clock changes at midnight. In Amman, 00:30 came twice until 2021.
func TestWhereADayBegins(t *testing.T) {
	for _, name := range []string{"UTC", "Europe/Berlin", "Asia/Kolkata", "America/New_York", "Atlantic/Azores", "America/Santiago", "America/Havana", "Africa/Cairo", "Asia/Beirut", "Australia/Lord_Howe", "Asia/Amman"} {
		zone, err := time.LoadLocation(name)
		if err != nil {
			t.Fatal(err)
		}
		changes := 0
		for day := time.Date(2021, 1, 1, 12, 0, 0, 0, zone); day.Year() < 2028; day = day.AddDate(0, 0, 1) {
			from, to := begins(day, 0), begins(day, 1)
			if to.Sub(from) != 24*time.Hour {
				changes++
			}
			if from.Day() != day.Day() || to.Add(-time.Nanosecond).Day() != day.Day() || to.Day() == day.Day() {
				t.Errorf("%s: the day %s goes from %s to %s", name, day.Format(time.DateOnly), from, to)
			}
			for _, before := range []time.Duration{time.Nanosecond, 15 * time.Minute, 45 * time.Minute, time.Hour} {
				if from.Add(-before).Day() == day.Day() {
					t.Errorf("%s: %s begins earlier than %s", name, day.Format(time.DateOnly), from)
				}
			}
			if !begins(day.AddDate(0, 0, 1), 0).Equal(to) {
				t.Errorf("%s: there is a gap after %s", name, day.Format(time.DateOnly))
			}
		}
		if never := name == "UTC" || name == "Asia/Kolkata"; never != (changes == 0) {
			t.Errorf("%s: %d days are longer or shorter", name, changes)
		}
	}
}
