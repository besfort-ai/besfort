// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secret_test

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/pkg/secret"
)

// Names of fields that hold a secret on firewalls, switches and routers, however they are written.
const onDevices = `aaa_shared_secret accessToken accessToken_iotServer access_key access_token accountPassword accountkey acme_eab_key_hmac acmedns_password
acmeproxy_password active24_token ad_api_key admin_password af_api_password agent-user-override-key akamai_access_token akamai_client_secret
akamai_client_token ali_key ali_secret alicloud_access_key_secret anx_token apcfg_auto_cert_est_http_password apcfg_auto_cert_scep_password api-key
api_key arvan_token aurora_key aurora_secret authToken auth_key auth_pass auth_pass_phrase auth_password auth_password_l1 auth_password_l2 auth_pwd
auth_string auth_token authentication-key authentication_key authkey authpasswd authpwd autoCreatePsks autoLoginToken autodns_password aws_api_key
aws_secret_access_key azion_password azure_api_key azuredns_clientsecret base64_password bind-password bookmyname_password bridgeSsidPassword
builtInServerSecret bunny_api_key captive_portal_macauth_radius_secret captive_portal_radius_secret cf_key cf_token clearpass clientPassword
clientSecret client_secret clouddns_password cloudns_auth_password cmac-aes-128 cn_password coaPassword conoha_password constellix_key
constellix_secret cpanel_apitoken crl_private cups_api_key curanet_authsecret cy_password dd_api_key ddns_key ddns_password ddnss_token dedyn_token
df_password dh_api_key dns_1984hostingone984hosting_password dns_acmednsacmedns_password dns_acmeproxyacmeproxy_password dns_active24active24_token
dns_adad_api_key dns_aliali_key dns_aliali_secret dns_anxanx_token dns_artfilesaf_api_password dns_arvanarvan_token dns_auroraaurora_key
dns_auroraaurora_secret dns_autodnsautodns_password dns_awsaws_secret_access_key dns_azionazion_password dns_azureazuredns_clientsecret
dns_bookmynamebookmyname_password dns_bunnybunny_api_key dns_cfcf_key dns_cfcf_token dns_clouddnsclouddns_password dns_cloudnscloudns_auth_password
dns_cncn_password dns_conohaconoha_password dns_constellixconstellix_key dns_constellixconstellix_secret dns_cpanelcpanel_apitoken
dns_curanetcuranet_authsecret dns_cyoncy_password dns_ddnssddnss_token dns_desecdedyn_token dns_dfdf_password dns_dgondo_api_key
dns_dnsexitdnsexit_api_key dns_dnsexitdnsexit_auth_pass dns_dnshomednshome_subdomainpassword dns_dnsservicesdnsservices_password dns_doapido_letoken
dns_dodo_pw dns_domeneshopdomeneshop_secret dns_domeneshopdomeneshop_token dns_dpdp_key dns_dpidpi_key dns_dreamhostdh_api_key
dns_duckdnsduckdns_token dns_durablednsdd_api_key dns_dyndyn_password dns_dynudynu_secret dns_easydnseasydns_key dns_easydnseasydns_token
dns_edgednsakamai_access_token dns_edgednsakamai_client_secret dns_edgednsakamai_client_token dns_euserveuserv_password dns_exoscaleexoscale_api_key
dns_exoscaleexoscale_secret_key dns_fornexfornex_api_key dns_freednsfreedns_password dns_gandi_livednsgandi_livedns_key dns_gcoregcore_key
dns_gdgd_secret dns_geoscalinggeoscaling_password dns_googledomainsgoogledomains_access_token dns_hehe_password dns_hetznerhetzner_token
dns_hexonethexonet_password dns_hostingdehostingde_apikey dns_huaweicloudhuaweicloud_password dns_infobloxinfoblox_creds
dns_infomaniakinfomaniak_api_token dns_internetbsinternetbs_api_key dns_internetbsinternetbs_api_password dns_inwxinwx_password
dns_inwxinwx_shared_secret dns_ionosionos_secret dns_ipv64ipv64_token dns_ispconfigispc_password dns_kaskas_authdata dns_meme_key dns_meme_secret
dns_technitiumtechnitium_token dnsexit_api_key dnsexit_auth_pass dnshome_subdomainpassword dnsservices_password do_api_key do_letoken do_pw
domeneshop_secret domeneshop_token dot1x-password dp_key dpi_key duckdns_token dyn_password dynu_secret eab_key_hmac eap_password easydns_key
easydns_token enc_key enckey encryptionPsk encryption_key euserv_password exoscale_api_key exoscale_secret_key fixed_key fornex_api_key
forticlient_reg_key fortipresence_secret freedns_password gandi_livedns_key gcore_key gd_secret geoscaling_password gikRekeyPskEnable globalMapToken
googledomains_access_token group_authentication_secret group_password ha_shared_secret ha_sync_password he_password hetzner_token hexonet_password
history0 history1 hmac-sha1 hmac-sha2-256 hostingde_apikey http_password huaweicloud_password infoblox_creds infomaniak_api_token inter_controller_key
intervalPskType inwx_password inwx_shared_secret ionos_secret ipsecpsk ipv64_token ispc_password
kas_authdata key_passwd key_password key_string keydata keytab l2tp_pre_shared_key ldap_bindpw ldap_password login_passwd login_password
logon_password loidPassword mac_auth_password md5-cfg md5_key me_key me_secret merPassword mfa_password modem_passwd motp_pin motp_secret n_mhae_key
naspassword one984hosting_password one_time_password ospf_auth_text_key ospfv2_auth_text_key overrideSsidPassword passcode passcode_history passkey
passphrase passwd passwd1 passwd2 passwd3 passwd_value password password-string password-text password-type password2 password3 password4 password5
passwordModified passwordType password_hash passwordfld phash ppk_secret ppp_password ppsk ppskList ppskNameList ppskProfileId ppskProfileName
ppskSetting pptp_password pre-shared-key preSharedKey pre_shared_key presharedKey preshared_key presharedkey priv_pass_phrase priv_pwd privacyPassword
private-key privateKey privateKeyFileId privateKeyFileMd5 privateKeyFileName privateKeyPassword private_data_encryption_key private_key privatekey
privpwd proxy_passwd proxy_password prv prv_payload psk pskSetting psksecret psksecret_remote radius_secret regularPassword rekeyPskInterval
requestToken rsso_secret sae_password sam_cwp_password sam_password sam_private_key_password scep_password secondary_key secondary_secret secret
secret-type secret_key secret_token secure-proxy-password server_key serverauthkey shardedSecret shared_secret shared_secrets sim1_pin_code
sim2_pin_code sim_pin simplePassword ssh_hostkey_password ssh_hsk_password ssidPassword sso_attribute_key sso_password stats_password tc_api_key
technitium_token tertiary_key tertiary_secret tls_auth token uninstall-password uploadpass url_hash_key varclientpasswordinput varclientsharedsecret
varusersmotpinitsecret varusersmotppin varuserspassword vcenter_password versionPsk vm_auth_key voipPhoneNumberPasswordLimit wan_port_auth_password
wan_port_auth_password auth-key webrootftppassword`

func TestNamesOnDevices(t *testing.T) {
	for name := range strings.FieldsSeq(onDevices) {
		for _, name := range []string{name, strings.ReplaceAll(name, "_", "-"), strings.ToUpper(name)} {
			if !secret.Field(name) {
				t.Errorf("a field called %q can hold a secret", name)
			}
		}
	}
	for _, name := range []string{"ca", "certificate", "public_key", "ssh_public_key1", "bmr_hostname", "key", "value", "tls", "hash", "spi", "history", "history_days", "cpu_history_60", "private", "is_private", "private_ip", "tls_authentication", "auth", "hmac", "hmac_algorithm", "md5"} {
		if secret.Field(name) {
			t.Errorf("a field called %q holds no secret", name)
		}
	}
}

// A private key in base64 is one wherever it begins in the text, and also when it was cut.
func TestKeyInBase64(t *testing.T) {
	const pem = "-----BEGIN " + "PRIVATE KEY-----\nTUFERSBVUA==\n-----END " + "PRIVATE KEY-----\n"
	for before := range 7 {
		for _, code := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding} {
			text := code.EncodeToString([]byte(strings.Repeat("\n", before) + pem))
			for _, text := range []string{text, text[:30], "the key " + text + " is new"} {
				if !secret.In(text) {
					t.Errorf("%d signs in front: %s", before, text)
				}
			}
		}
	}
}

func TestLikeKey(t *testing.T) {
	random := rand.NewChaCha8([32]byte{}) // the same ones each time
	missed := map[string]int{}
	const names, keys = 8, 2000
	for range keys {
		b := make([]byte, 32)
		_, _ = random.Read(b)
		for form, key := range map[string]string{
			"hex": hex.EncodeToString(b), "short hex": hex.EncodeToString(b[:16]), "capitals": strings.ToUpper(hex.EncodeToString(b)),
			"base64": base64.StdEncoding.EncodeToString(b), "of an address": base64.RawURLEncoding.EncodeToString(b), "base32": base32.StdEncoding.EncodeToString(b),
			"in lines": base64.StdEncoding.EncodeToString(b)[:22] + "\n" + base64.StdEncoding.EncodeToString(b)[22:],
		} {
			for _, name := range []string{"x1", "", "value", "session_id", "key", "hash", "tls", "hmac-sha1"} {
				if !secret.LikeKey(name, key) {
					missed[form]++
				}
			}
		}
	}
	for form, n := range missed { // a random text can look like a word, but seldom
		if n*200 > names*keys {
			t.Errorf("%s: %d of %d keys look like none", form, n, names*keys)
		}
	}
	const long = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	for _, c := range [][2]string{
		{"x", "3f2504e0-4f89-41d3-9a0c-0305e82c3301"}, {"id", long[:32]}, {"site_id", long[:24]}, {"deviceUid", long[:32]}, {"guid", long[:32]},
		{"serial", "FGVMEV0000000001"}, {"serial_number", long[:40]}, {"x", "SN-2026-0012-AB34"}, {"x", "CN0X1A2B7016385C00F1A00"},
		{"sha256", long}, {"certificate_hash", long}, {"cert_sha1", long[:40]}, {"skid", long[:40]}, {"akid", long[:40]}, {"fingerprint", long}, {"thumbprint", long[:40]}, {"checksum", long}, {"public_key", "mC8zq0pYt3Kf7dLw2Xn9Vb4Rj6Hs1Ga5Ue8To0Ic3E="},
		{"x", "SHA256:mC8zq0pYt3Kf7dLw2Xn9Vb4Rj6Hs1Ga5Ue8To0Ic3E"}, {"x", strings.TrimSuffix(strings.Repeat("9f:", 32), ":")},
		{"mac", "00:11:22:33:44:55"}, {"mac", "001122334455"}, {"mac", "0011.2233.4455"},
		{"version", "v7.4.14-build2829"}, {"commit", long[:40]}, {"x", "3.1.4-20261228123456"}, {"firmware", "RouterOS_7_21_1_arm64_2026Dec28"},
		{"x", "TenGigabitEthernet1/0/24"}, {"x", "/api/v1/Status/Interfaces2/all"}, {"x", "Office-Switch-Building-2-Floor3-Room14"}, {"x", "interfaceStatusReportFor24Hours"}, {"x", "2026-12-28T12:00:00Z"},
		{"x", "123456789012345678901234567890123456"}, {"x", strings.Repeat("0", 64)}, {"x", "A long text about version 2 of the FortiGate in Room 14"}, {"key", "status"}, {"key", "interface1"}, {"key", "port-channel12"}, {"key", "MaxConnections2"}, {"x", ""},
	} {
		if secret.LikeKey(c[0], c[1]) {
			t.Errorf("%s: %s is no key", c[0], c[1])
		}
	}
}

func TestMoreForms(t *testing.T) {
	const x = "canary99Xyz"
	for _, key := range []string{"sk_" + "live_" + x + x, "rk_" + "test_" + x + x, "whsec_" + x + x, "AIza" + x + x + x + "-_", "GOCSPX-" + x + x, "ya29." + x + x, "npm_" + x + x + x, "SG." + x + x + "." + x + x} {
		for _, text := range []string{key, "for the mails: " + key + ", since May", "x=" + key} {
			if out := secret.Hide(text, "-"); strings.Contains(out, x) {
				t.Errorf("%s: %s", text, out)
			}
		}
	}
	for _, text := range []string{"npm_config_registry_of_the_office", "SG.Office.Room", "sk_live_status", "task_live_1234567890123456", "AIzawa", "ya29.1", "MSG.0123456789abcdefg.0123456789abcdefg", "npm_package_config_directory_name_old"} {
		if secret.In(text) {
			t.Errorf("%s is no key", text)
		}
	}
}

func TestKeysInAddresses(t *testing.T) {
	const x = "canary99Xyz"
	for text, stays := range map[string]string{
		"https://api.example.com/v1/items?key=" + x + x:               "https://api.example.com/v1/items?key=-",
		"see api.example.com/v1?a=1&key=" + x + "b7, thanks":          "see api.example.com/v1?a=1&key=-, thanks",
		"admin:" + x + "@db.example.com:5432/app":                     "admin:-@db.example.com:5432/app",
		"backup to svc:" + x + "!@nas/share":                          "backup to svc:-@nas/share",
		"app:canary99xyz@db:5432/app, and more":                       "app:-@db:5432/app, and more",
		"app:canary99xyz@db.example.com:5432":                         "app:-@db.example.com:5432",
		"admin:" + x + "@192.0.2.7":                                   "admin:-@192.0.2.7",
		"https://hooks.example.com/services/T0AB/B0CD/" + x + x:       "https://hooks.example.com/-",
		"https://chat.example.com/api/webhooks/1234567890/" + x + x:   "https://chat.example.com/api/webhooks/-",
		"chat.example.com/api/webhooks/1234567890/" + x + x + "?a=1":  "chat.example.com/api/webhooks/-?a=1",
		"https://a.webhook.example.com/webhookb2/" + x + x + "@b/c/d": "https://a.webhook.example.com/-",
		"https://api.example.org/bot1234567:" + x + x + x + "/send":   "https://api.example.org/bot-/send",
	} {
		if out := secret.Hide(text, "-"); out != stays {
			t.Errorf("%s: %s", text, out)
		}
	}
	for _, text := range []string{"https://docs.example.com/webhooks/how-to-set-up-a-webhook", "https://git.example.com/hooks/pre-commit-example", "https://x.example.com/list?key=office", "https://x.example.com/list?key=ports-of-the-office",
		"mail:anna.muster@example.org", "mailto:anna1990@example.org", "E-Mail:it2024@example.org", "sip:phone4021@pbx.example.org", "contact:support24@example.com",
		"rule:net10-24@site.example.org", "vpn:branch01@hq/lan", "Mail:Anna1990@example.org", "contact:anna@example.org", "ssh root@192.0.2.7", "git@example.com:team/network.git", "image:latest@sha256:0123456789abcdef", "vlan:office12 at 7:30", "webhook/notification", "https://example.com/robot123"} {
		if secret.In(text) {
			t.Errorf("%s has no key: %s", text, secret.Hide(text, "-"))
		}
	}
}
