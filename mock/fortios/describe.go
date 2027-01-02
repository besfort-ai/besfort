// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortios

import "encoding/json"

// descriptions are what the mock says about its tables, in the form of a FortiGate. The entries of the tables that no
// fixture has stand in settingsEntries. Everything is made up.
var descriptions = map[string]string{
	"/api/v2/cmdb/system/ntp": `{"path":"system","name":"ntp","category":"complex","access_group":"sysgrp","children":{
		"ntpsync":{"name":"ntpsync","category":"unitary","type":"option","help":"Take the time from a server.","default":"disable","options":[{"name":"enable"},{"name":"disable"}]},
		"syncinterval":{"name":"syncinterval","category":"unitary","type":"integer","default":"60","min-value":1,"max-value":1440},
		"key":{"name":"key","category":"unitary","type":"password","size":59},
		"key-id":{"name":"key-id","category":"unitary","type":"integer","default":"0"},
		"ntpserver":{"name":"ntpserver","category":"table","mkey":"id","children":{
			"id":{"name":"id","category":"unitary","type":"integer","required":true},
			"server":{"name":"server","category":"unitary","type":"string","size":63},
			"key":{"name":"key","category":"unitary","type":"password","size":64}}}}}`,
	"/api/v2/cmdb/router/static": `{"path":"router","name":"static","category":"table","mkey":"seq-num","mkey_type":"integer","access_group":"netgrp","children":{
		"seq-num":{"name":"seq-num","category":"unitary","type":"integer","required":true},
		"status":{"name":"status","category":"unitary","type":"option","default":"enable","options":[{"name":"enable"},{"name":"disable"}]},
		"dst":{"name":"dst","category":"unitary","type":"ipv4-classnet","default":"0.0.0.0 0.0.0.0"},
		"gateway":{"name":"gateway","category":"unitary","type":"ipv4-address","default":"0.0.0.0"},
		"device":{"name":"device","category":"unitary","type":"string","datasource":["system.interface.name"]},
		"distance":{"name":"distance","category":"unitary","type":"integer","default":"10"},
		"comment":{"name":"comment","category":"unitary","type":"var-string","default":""}}}`,
	"/api/v2/cmdb/router/policy": `{"path":"router","name":"policy","category":"table","mkey":"seq-num","mkey_type":"integer","access_group":"netgrp","children":{
		"seq-num":{"name":"seq-num","category":"unitary","type":"integer","required":true},
		"status":{"name":"status","category":"unitary","type":"option","default":"enable","options":[{"name":"enable"},{"name":"disable"}]},
		"src":{"name":"src","category":"table","mkey":"subnet","children":{"subnet":{"name":"subnet","category":"unitary","type":"string","required":true}}},
		"gateway":{"name":"gateway","category":"unitary","type":"ipv4-address","default":"0.0.0.0"},
		"output-device":{"name":"output-device","category":"unitary","type":"string","datasource":["system.interface.name"]},
		"comments":{"name":"comments","category":"unitary","type":"var-string","default":""}}}`,
	"/api/v2/cmdb/system/ddns": `{"path":"system","name":"ddns","category":"table","mkey":"ddnsid","mkey_type":"integer","access_group":"netgrp","children":{
		"ddnsid":{"name":"ddnsid","category":"unitary","type":"integer","required":true},
		"ddns-server":{"name":"ddns-server","category":"unitary","type":"option","required":true,"options":[{"name":"dyndns.org"},{"name":"noip.com"}]},
		"ddns-domain":{"name":"ddns-domain","category":"unitary","type":"string","default":""},
		"ddns-password":{"name":"ddns-password","category":"unitary","type":"password"},
		"monitor-interface":{"name":"monitor-interface","category":"table","mkey":"interface-name","children":{
			"interface-name":{"name":"interface-name","category":"unitary","type":"string","datasource":["system.interface.name"]}}}}}`,
	"/api/v2/cmdb/system/link-monitor": `{"path":"system","name":"link-monitor","category":"table","mkey":"name","mkey_type":"string","access_group":"netgrp","children":{
		"name":{"name":"name","category":"unitary","type":"string","required":true},
		"srcintf":{"name":"srcintf","category":"unitary","type":"string","default":"","datasource":["system.interface.name"]},
		"interval":{"name":"interval","category":"unitary","type":"integer","default":"500"},
		"ha-priority":{"name":"ha-priority","category":"unitary","type":"integer","default":"1"},
		"ipv6":{"name":"ipv6","category":"complex","children":{"ip6-allowaccess":{"name":"ip6-allowaccess","category":"unitary","type":"option","options":[{"name":"ping"},{"name":"https"}]}}},
		"status":{"name":"status","category":"unitary","type":"option","default":"enable","options":[{"name":"enable"},{"name":"disable"}]}}}`,
	"/api/v2/cmdb/vpn.certificate/local": `{"path":"vpn.certificate","name":"local","category":"table","mkey":"name","mkey_type":"string","access_group":"vpngrp","children":{
		"name":{"name":"name","category":"unitary","type":"string","required":true},
		"password":{"name":"password","category":"unitary","type":"password"},
		"private-key":{"name":"private-key","category":"unitary","type":"user"},
		"certificate":{"name":"certificate","category":"unitary","type":"user"}}}`,
	"/api/v2/cmdb/system.snmp/community": `{"path":"system.snmp","name":"community","category":"table","mkey":"id","mkey_type":"integer","access_group":"sysgrp","children":{
		"id":{"name":"id","category":"unitary","type":"integer","required":true},
		"name":{"name":"name","category":"unitary","type":"string"},
		"status":{"name":"status","category":"unitary","type":"option","default":"enable","options":[{"name":"enable"},{"name":"disable"}]}}}`,
	"/api/v2/cmdb/firewall/policy": `{"path":"firewall","name":"policy","category":"table","mkey":"policyid","mkey_type":"integer","access_group":"fwgrp.policy","children":{
		"policyid":{"name":"policyid","category":"unitary","type":"integer","required":true},
		"name":{"name":"name","category":"unitary","type":"string"},
		"action":{"name":"action","category":"unitary","type":"option","default":"deny","options":[{"name":"accept"},{"name":"deny"},{"name":"ipsec"}]},
		"users":{"name":"users","category":"table","mkey":"name","children":{"name":{"name":"name","category":"unitary","type":"string","datasource":["user.local.name"]}}},
		"groups":{"name":"groups","category":"table","mkey":"name","children":{"name":{"name":"name","category":"unitary","type":"string","datasource":["user.group.name"]}}},
		"fsso-groups":{"name":"fsso-groups","category":"table","mkey":"name","children":{"name":{"name":"name","category":"unitary","type":"string","datasource":["user.adgrp.name"]}}},
		"comments":{"name":"comments","category":"unitary","type":"var-string","default":""}}}`,
	"/api/v2/cmdb/user/local": `{"path":"user","name":"local","category":"table","mkey":"name","mkey_type":"string","access_group":"authgrp","children":{
		"name":{"name":"name","category":"unitary","type":"string","required":true},
		"passwd":{"name":"passwd","category":"unitary","type":"password"},
		"passwd-policy":{"name":"passwd-policy","category":"unitary","type":"string","datasource":["user.password-policy.name"]}}}`,
}

var settingsEntries = map[string]string{
	"/api/v2/cmdb/system/ntp": `{"ntpsync":"enable","syncinterval":60,"key":"ENC made-up-1","key-id":0,"new-field":"made-up-2",
		"ntpserver":[{"id":1,"q_origin_key":1,"server":"ntp1.example.net","key":""},{"id":2,"q_origin_key":2,"server":"ntp2.example.net","key":"ENC made-up-3"}]}`,
	"/api/v2/cmdb/router/static": `[{"seq-num":1,"q_origin_key":1,"status":"enable","dst":"0.0.0.0 0.0.0.0","gateway":"192.0.2.1","device":"wan1","comment":""},
		{"seq-num":2,"q_origin_key":2,"status":"disable","dst":"10.20.0.0 255.255.0.0","gateway":"192.168.1.2","device":"lan","comment":"old office"}]`,
	"/api/v2/cmdb/router/policy": `[{"seq-num":1,"q_origin_key":1,"status":"enable","src":[{"subnet":"10.1.0.0/255.255.0.0","q_origin_key":"10.1.0.0/255.255.0.0"}],"gateway":"192.0.2.1","output-device":"wan1","comments":"first"},
		{"seq-num":2,"q_origin_key":2,"status":"enable","src":[],"gateway":"192.0.2.9","output-device":"wan2","comments":"second"},
		{"seq-num":3,"q_origin_key":3,"status":"enable","src":[],"gateway":"0.0.0.0","output-device":"","comments":"third"}]`,
	"/api/v2/cmdb/system/ddns": `[{"ddnsid":1,"q_origin_key":1,"ddns-server":"noip.com","ddns-domain":"office.example.net","ddns-password":"ENC made-up-8",
		"monitor-interface":[{"interface-name":"wan1","q_origin_key":"wan1"}]}]`,
	"/api/v2/cmdb/system/link-monitor": `[{"name":"provider","q_origin_key":"provider","srcintf":"wan1","interval":500,"ha-priority":1,"ipv6":{"ip6-allowaccess":""},"status":"enable"},
		{"name":"second","q_origin_key":"second","srcintf":"wan2","interval":500,"ha-priority":5,"ipv6":{"ip6-allowaccess":""},"status":"enable"}]`,
	"/api/v2/cmdb/vpn.certificate/local": `[{"name":"vpn-office","q_origin_key":"vpn-office","password":"ENC made-up-4","private-key":"made-up-5","certificate":"made-up public part"}]`,
	"/api/v2/cmdb/system.snmp/community": `[{"id":1,"q_origin_key":1,"name":"made-up-6","status":"enable"}]`,
	"/api/v2/cmdb/user/local":            `[{"name":"anna","q_origin_key":"anna","passwd":"ENC made-up-7","passwd-policy":"strict"}]`,
}

// described is the answer to a question for the description of a table, or nil.
func described(path string) any {
	if text, ok := descriptions[path]; ok {
		return json.RawMessage(text)
	}
	return nil
}
