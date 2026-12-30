// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package veeam is a small simulation of the REST API of Veeam Backup & Replication for tests. It follows Veeam's
// public guide of the API. All answers are made up.
package veeam

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ID is the application of the relay.
const ID = "urn:veeam:oauth:client:app-00000000made0up000000000000abcde"

// Object is an answer.
type Object = map[string]any

// Server answers like one backup server.
type Server struct {
	mu      sync.Mutex
	secret  string
	token   string
	tokens  []string
	ended   int // how many of the tokens a restart has ended
	signIns int
	others  []string

	// Time is the answer to the question for the clock.
	Time Object
	// Jobs and Runs are the entries of the two lists. Runs are in the order in which they began.
	Jobs, Runs []Object
	// Objects are the machines in the backups, and Copies what each of them has, by its ID, the oldest first.
	Objects []Object
	Copies  map[string][]Object
	// Backups say in which storage the copies are.
	Backups []Object
	// Storage are the places where the backups are.
	Storage []Object
	// Swapped are the names of the storage that is set up for drives that somebody swaps.
	Swapped map[string]bool
	// Lasts is how many seconds a token is good for.
	Lasts int
	// Several keeps the older tokens good when somebody signs in again, for several relays at the same time.
	Several bool
}

// New builds a server that lets in the application with this secret.
func New(secret string) *Server {
	return &Server{
		secret: secret, Lasts: 900,
		Time: Object{"serverTime": "2026-12-25T08:30:15.1234567+01:00", "timeZone": "(UTC+01:00) Made-up time zone", "ianaTimeZoneId": "Etc/GMT-1"},
		Jobs: []Object{
			Job(1, "Office servers", "Success", nil),
			Job(2, "Accounting", "Failed", Object{"objectsCount": 1, "lastRun": "2026-12-25T01:00:04.5+01:00"}),
			Job(3, "Shared folders", "Warning", Object{"type": "FileBackup", "workload": "File"}),
			Job(4, "Second building", "None", Object{"type": "BackupCopy", "status": "Running", "lastRun": "2026-12-25T08:01:00+01:00", "runAfterJob": Object{"jobName": "Office servers", "jobId": id(1)}, "nextRun": nil}),
			Job(5, "Old intranet", "None", Object{"status": "Disabled", "nextRunPolicy": "<Disabled>", "lastRun": "0001-01-01T00:00:00", "nextRun": nil}),
		},
		Runs: []Object{
			Run(1, "mail", "Success", Object{"creationTime": "2026-12-20T22:00:10+01:00", "endTime": "2026-12-20T22:09:10+01:00"}),
			Run(2, "mail", "Success", nil),
			Run(3, "printserver", "Success", nil),
			Run(4, "ledger", "Failed", Object{"creationTime": "2026-12-25T01:00:09.25+01:00", "endTime": "2026-12-25T01:02:00+01:00", "result": result("Failed", "Made up: the disk of this machine can't be read.", false)}),
			Run(5, "plans on the file server", "Warning", Object{"creationTime": "2026-12-25T02:00:00+01:00", "endTime": "2026-12-25T02:30:00+01:00", "result": result("Warning", "Made up: two files were open.", false)}),
			Run(6, "intranet", "Failed", Object{"creationTime": "2026-12-25T03:00:00+01:00", "endTime": "2026-12-25T03:01:00+01:00", "result": result("Failed", "Made up: somebody stopped it.", true)}),
			Run(7, "archive", "None", Object{"creationTime": "2026-12-25T08:10:00+01:00", "endTime": nil, "state": "Working"}),
		},
		Objects: []Object{
			Machine(1, "mail", 3, nil), Machine(2, "printserver", 2, nil), Machine(3, "ledger", 2, Object{"lastRunFailed": true}),
			Machine(4, "plans on the file server", 1, Object{"platformName": "UnstructuredData", "type": "Share"}), Machine(5, "intranet", 1, nil), Machine(6, "archive", 0, nil),
		},
		Copies: map[string][]Object{
			ObjectID(1): {Copy(1, "2026-12-22T22:05:00+01:00", nil), Copy(1, "2026-12-23T22:05:00+01:00", nil), Copy(1, "2026-12-24T22:05:00.5+01:00", nil)},
			ObjectID(2): {Copy(2, "2026-12-23T22:06:00+01:00", nil), Copy(2, "2026-12-24T22:06:00+01:00", Object{"malwareStatus": "Suspicious"})},
			ObjectID(3): {Copy(3, "2026-12-20T01:02:00+01:00", nil), Copy(3, "2026-12-25T01:02:00+01:00", Object{Corrupted: true})},
			ObjectID(4): {Copy(4, "2026-12-25T02:30:00+01:00", nil)},
			ObjectID(5): {Copy(5, "2026-12-24T03:00:00+01:00", Object{Incomplete: true})},
		},
		Backups: []Object{Backup(0, 0, "Storage in the cellar", nil)},
		Storage: []Object{
			Place(0, "Storage in the cellar", 4000.5, 999.9, Object{"usedSpaceGB": 2500}),
			Place(1, "Second building", 2000, 100, Object{"type": "LinuxHardened", "usedSpaceGB": 1500}),
			Place(2, "Far away", 0, 0, Object{"type": "S3Compatible", "usedSpaceGB": 512.5}),
			Place(3, "Old disk", 500, 400, Object{"usedSpaceGB": 90, "isOnline": false, "isOutOfDate": true}),
		},
	}
}

// Corrupted and Incomplete mark a copy for the filters. The answer has isCorrupted and isIncomplete only when a test puts
// them there: Veeam's guide names both, but not as something that is always there.
const (
	Corrupted  = "-corrupted"
	Incomplete = "-incomplete"
	// Elsewhere marks a copy that comes although the question was for another backup.
	Elsewhere = "-elsewhere"
)

// ObjectID is the ID of a machine.
func ObjectID(n int) string { return id(4000 + n) }

// Machine is an entry of the list of machines. All of them are in the same backup. fields replace the usual ones. A machine
// in two backups is there twice with the same ID, and a computer with an agent or a share has no objectId.
func Machine(n int, name string, copies int, fields Object) Object {
	return with(fields, Object{
		"id": ObjectID(n), "name": name, "type": "VM", "platformName": "HyperV", "platformId": id(0), "backupId": id(5000), "objectId": id(6000 + n),
		"restorePointsCount": copies, "size": 1 << 30, "lastRunFailed": false, "path": "host\\" + name,
	})
}

// Copy is a copy of the machine n. fields replace the usual ones.
func Copy(n int, created string, fields Object) Object {
	return with(fields, Object{
		"id": id(7000 + n), "name": "not the name of the machine", "type": "Increment", "platformName": "HyperV", "platformId": id(0), "backupId": id(5000),
		"creationTime": created, "malwareStatus": "Clean", "allowedOperations": []string{}, "backupFileId": id(8000),
	})
}

// BackupID is the ID of a backup. Machines and copies are in the backup 0 when nothing else is said.
func BackupID(n int) string { return id(5000 + n) }

// PlaceID is the ID of a storage.
func PlaceID(n int) string { return id(900 + n) }

// Backup is an entry of the list of backups. Its copies are in the storage with this number. fields replace the usual ones.
func Backup(n, place int, name string, fields Object) Object {
	return with(fields, Object{
		"id": BackupID(n), "name": fmt.Sprint("Backup ", n), "jobId": id(1), "jobType": "HyperVBackup", "policyUniqueId": id(0), "platformName": "HyperV", "platformId": id(0),
		"creationTime": "2026-12-01T22:00:00+01:00", "repositoryId": PlaceID(place), "repositoryName": name,
	})
}

// Place is an entry of the list of storage. fields replace the usual ones.
func Place(n int, name string, capacity, free float64, fields Object) Object {
	return with(fields, Object{
		"id": id(900 + n), "name": name, "type": "WinLocal", "description": "Made by OFFICE\\not-asked-for", "hostId": id(800), "hostName": "not-asked-for.example.lan",
		"path": "X:\\not-asked-for", "capacityGB": capacity, "freeGB": free, "usedSpaceGB": 700, "isOnline": true, "isOutOfDate": false,
	})
}

// Job is an entry of the list of jobs. fields replace the usual ones.
func Job(n int, name, last string, fields Object) Object {
	return with(fields, Object{
		"id": id(n), "name": name, "type": "HyperVBackup", "workload": "Vm", "status": "Inactive", "lastResult": last,
		"lastRun": "2026-12-24T22:00:03.123+01:00", "nextRun": "2026-12-25T22:00:00+01:00", "nextRunPolicy": "made up",
		"description": "Made by OFFICE\\not-asked-for", "repositoryId": id(900), "repositoryName": "Storage in the cellar",
		"objectsCount": 12, "sessionId": id(1000 + n), "highPriority": false, "progressPercent": 0, "isStorageSnapshot": false,
	})
}

// Run is an entry of the list of runs. fields replace the usual ones.
func Run(n int, name, end string, fields Object) Object {
	status := end
	if end == "None" {
		status = "InProgress"
	}
	return with(fields, Object{
		"id": id(2000 + n), "name": name, "type": "Backup", "sessionType": "BackupJob", "state": "Stopped", "status": status, "result": result(end, end, false),
		"creationTime": "2026-12-24T22:00:10.5+01:00", "endTime": "2026-12-24T22:08:10+01:00", "sessionId": id(1001), "repositoryId": id(900), "restorePointId": id(3000 + n), "usn": n,
	})
}

func result(word, message string, canceled bool) Object {
	return Object{"result": word, "message": message, "isCanceled": canceled}
}

func with(fields, usual Object) Object {
	for k, v := range fields {
		usual[k] = v
	}
	return usual
}

func id(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

// SignIns is how often somebody got a token.
func (s *Server) SignIns() int { s.mu.Lock(); defer s.mu.Unlock(); return s.signIns }

// Others are the requests that were neither the sign-in nor a GET without a body.
func (s *Server) Others() []string { s.mu.Lock(); defer s.mu.Unlock(); return s.others }

// Tokens are all that it has given out.
func (s *Server) Tokens() []string { s.mu.Lock(); defer s.mu.Unlock(); return slices.Clone(s.tokens) }

// Token is the one that is good now.
func (s *Server) Token() string { s.mu.Lock(); defer s.mu.Unlock(); return s.token }

// Restart ends all tokens.
func (s *Server) Restart() { s.mu.Lock(); defer s.mu.Unlock(); s.token, s.ended = "", len(s.tokens) }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	say := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	refuse := func(code int, kind string) {
		say(code, Object{"errorCode": kind, "message": "made up: " + kind, "resourceId": nil})
	}
	if r.Header.Get("x-api-version") != "1.3-rev3" {
		refuse(http.StatusBadRequest, "UnexpectedContent")
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/api/oauth2/token" {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<10))
		if string(body) != "grant_type=client_credentials" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			refuse(http.StatusBadRequest, "UnexpectedContent")
			return
		}
		if want := "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(ID)+":"+url.QueryEscape(s.secret))); r.Header.Get("Authorization") != want {
			refuse(http.StatusUnauthorized, "AccessDenied")
			return
		}
		s.signIns++
		s.token = rand.Text() + "." + rand.Text()
		s.tokens = append(s.tokens, s.token)
		say(http.StatusOK, Object{"access_token": s.token, "token_type": "bearer", "expires_in": s.Lasts})
		return
	}
	if body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<10)); r.Method != http.MethodGet || len(body) > 0 {
		s.others = append(s.others, r.Method+" "+r.URL.Path)
		refuse(http.StatusForbidden, "AccessDenied")
		return
	}
	good := s.tokens[s.ended:]
	if !s.Several {
		good = good[max(0, len(good)-1):]
	}
	if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); !ok || !slices.Contains(good, token) {
		refuse(http.StatusUnauthorized, "AccessDenied")
		return
	}
	q := r.URL.Query()
	switch r.URL.Path {
	case "/api/v1/serverTime":
		say(http.StatusOK, s.Time)
	case "/api/v1/jobs/states":
		if q.Get("orderColumn") != "Name" || q.Get("orderAsc") != "true" {
			refuse(http.StatusBadRequest, "UnexpectedContent")
			return
		}
		say(http.StatusOK, page(s.Jobs, q))
	case "/api/v1/taskSessions":
		after, err := time.Parse(time.RFC3339, q.Get("createdAfterFilter"))
		if err != nil || q.Get("orderColumn") != "CreationTime" || q.Get("orderAsc") != "true" {
			refuse(http.StatusBadRequest, "UnexpectedContent")
			return
		}
		found := []Object{}
		for _, run := range s.Runs {
			text, _ := run["creationTime"].(string)
			at, err := time.Parse(time.RFC3339, text)
			if (err != nil || at.After(after)) && (q.Get("typeFilter") == "" || run["type"] == q.Get("typeFilter")) {
				found = append(found, run)
			}
		}
		say(http.StatusOK, page(found, q))
	case "/api/v1/backupObjects":
		if q.Get("orderColumn") != "Name" || q.Get("orderAsc") != "true" {
			refuse(http.StatusBadRequest, "UnexpectedContent")
			return
		}
		say(http.StatusOK, page(s.Objects, q))
	case "/api/v1/backups":
		if q.Get("orderColumn") != "Name" || q.Get("orderAsc") != "true" {
			refuse(http.StatusBadRequest, "UnexpectedContent")
			return
		}
		say(http.StatusOK, page(s.Backups, q))
	case "/api/v1/backupInfrastructure/repositories/states":
		if q.Get("orderColumn") != "Name" || q.Get("orderAsc") != "true" {
			refuse(http.StatusBadRequest, "UnexpectedContent")
			return
		}
		say(http.StatusOK, page(s.Storage, q))
	case "/api/v1/backupInfrastructure/repositories":
		if q.Get("orderColumn") != "Name" || q.Get("orderAsc") != "true" {
			refuse(http.StatusBadRequest, "UnexpectedContent")
			return
		}
		all := []Object{}
		for _, one := range s.Storage {
			all = append(all, Object{"id": one["id"], "name": one["name"], "type": one["type"], "repository": Object{"path": "X:\\not-asked-for", "advancedSettings": Object{"rotatedDrives": s.Swapped[fmt.Sprint(one["name"])]}}})
		}
		say(http.StatusOK, page(all, q))
	case "/api/v1/restorePoints":
		if q.Get("orderColumn") != "CreationTime" || q.Get("orderAsc") != "false" {
			refuse(http.StatusBadRequest, "UnexpectedContent")
			return
		}
		found := []Object{}
		all := s.Copies[q.Get("backupObjectIdFilter")]
		if !q.Has("backupObjectIdFilter") {
			for _, id := range slices.Sorted(maps.Keys(s.Copies)) {
				all = append(all, s.Copies[id]...)
			}
			slices.SortStableFunc(all, func(a, b Object) int { // the newest is last here, as in the list of one machine
				return made(a).Compare(made(b))
			})
		}
		for _, one := range slices.Backward(all) {
			if backup := q.Get("backupIdFilter"); backup != "" && one[Elsewhere] != true && !strings.EqualFold(fmt.Sprint(one["backupId"]), backup) {
				continue
			}
			if q.Get("isCorruptedFilter") == "false" && one[Corrupted] == true || q.Get("isIncompleteFilter") == "false" && one[Incomplete] == true {
				continue
			}
			sent := maps.Clone(one)
			delete(sent, Corrupted)
			delete(sent, Incomplete)
			delete(sent, Elsewhere)
			found = append(found, sent)
		}
		say(http.StatusOK, page(found, q))
	default:
		refuse(http.StatusNotFound, "NotFound")
	}
}

// made is when a copy was made. Without a zone, it is in the time of the server.
func made(o Object) time.Time {
	s := fmt.Sprint(o["creationTime"])
	at, err := time.Parse(time.RFC3339, s)
	if err != nil {
		at, _ = time.Parse(time.RFC3339, s+"+01:00")
	}
	return at
}

// page is the part of a list that a request asks for.
func page(all []Object, q url.Values) Object {
	skip, _ := strconv.Atoi(q.Get("skip"))
	limit, err := strconv.Atoi(q.Get("limit"))
	if err != nil {
		limit = 200
	}
	from := min(max(skip, 0), len(all))
	part := append([]Object{}, all[from:min(from+max(limit, 0), len(all))]...)
	return Object{"data": part, "pagination": Object{"total": len(all), "count": len(part), "skip": skip, "limit": limit}}
}
