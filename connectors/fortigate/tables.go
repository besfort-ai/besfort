// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import "strings"

// tables are the names to search in. Each is a command of FortiOS: system.dhcp/server is "config system dhcp server".
var tables = strings.Fields(`
alertemail/setting antivirus/exempt-list antivirus/profile antivirus/quarantine antivirus/settings application/classification-rule
application/classification-scope application/classification-settings application/custom application/group application/list application/name
application/rule-settings application/unsanctioned-apps authentication/rule authentication/scheme authentication/setting automation/setting azure/nva
azure/vwan-ingress-public-IPs azure/vwan-slb casb/profile casb/saas-application casb/user-activity certificate/ca certificate/crl certificate/hsm-local
certificate/local certificate/remote diameter-filter/profile dlp/data-type dlp/dictionary dlp/exact-data-match dlp/filepattern dlp/fp-doc-source dlp/label
dlp/profile dlp/sensitivity dlp/sensor dlp/settings dnsfilter/domain-filter dnsfilter/profile dpdk/cpus dpdk/global emailfilter/block-allow-list
emailfilter/bword emailfilter/dnsbl emailfilter/fortishield emailfilter/iptrust emailfilter/mheader emailfilter/options emailfilter/profile
endpoint-control/fctems endpoint-control/fctems-override endpoint-control/settings ethernet-oam/cfm extension-controller/dataplan
extension-controller/extender extension-controller/extender-profile extension-controller/extender-vap extension-controller/fortigate
extension-controller/fortigate-profile file-filter/profile firewall.ipmacbinding/setting firewall.ipmacbinding/table firewall.schedule/group
firewall.schedule/onetime firewall.schedule/recurring firewall.service/category firewall.service/custom firewall.service/group firewall.shaper/per-ip-shaper
firewall.shaper/traffic-shaper firewall.ssh/host-key firewall.ssh/local-ca firewall.ssh/local-key firewall.ssh/setting firewall.ssl/setting
firewall.wildcard-fqdn/custom firewall.wildcard-fqdn/group firewall/DoS-policy firewall/DoS-policy6 firewall/access-proxy
firewall/access-proxy-ssh-client-cert firewall/access-proxy-virtual-host firewall/access-proxy6 firewall/acl firewall/acl6 firewall/address firewall/address6
firewall/address6-template firewall/addrgrp firewall/addrgrp6 firewall/auth-portal firewall/central-snat-map firewall/city firewall/country
firewall/custom-tag firewall/decrypted-traffic-mirror firewall/dnstranslation firewall/global firewall/identity-based-route firewall/interface-policy
firewall/interface-policy6 firewall/internet-service firewall/internet-service-addition firewall/internet-service-append firewall/internet-service-botnet
firewall/internet-service-custom firewall/internet-service-custom-group firewall/internet-service-definition firewall/internet-service-extension
firewall/internet-service-fortiguard firewall/internet-service-group firewall/internet-service-ipbl-reason firewall/internet-service-ipbl-vendor
firewall/internet-service-list firewall/internet-service-name firewall/internet-service-owner firewall/internet-service-reputation
firewall/internet-service-sld firewall/internet-service-subapp firewall/ip-translation firewall/ippool firewall/ippool6 firewall/ipv6-eh-filter
firewall/ldb-monitor firewall/local-in-policy firewall/local-in-policy6 firewall/multicast-address firewall/multicast-address6 firewall/multicast-policy
firewall/multicast-policy6 firewall/network-service-dynamic firewall/on-demand-sniffer firewall/policy firewall/profile-group
firewall/profile-protocol-options firewall/proxy-address firewall/proxy-address6 firewall/proxy-addrgrp firewall/proxy-addrgrp6 firewall/proxy-policy
firewall/region firewall/security-policy firewall/shaping-policy firewall/shaping-profile firewall/sniffer firewall/ssl-server firewall/ssl-ssh-profile
firewall/traffic-class firewall/ttl-policy firewall/vendor-mac firewall/vip firewall/vip6 firewall/vipgrp firewall/vipgrp6 ftp-proxy/explicit
gui-notifications/settings icap/profile icap/server icap/server-group ips/custom ips/decoder ips/global ips/rule ips/rule-settings ips/sensor ips/settings
ips/view-map llm/proxy llm/server log.azure-security-center/filter log.azure-security-center/setting log.azure-security-center2/filter
log.azure-security-center2/setting log.disk/filter log.disk/setting log.fortianalyzer-cloud/filter log.fortianalyzer-cloud/override-filter
log.fortianalyzer-cloud/override-setting log.fortianalyzer-cloud/setting log.fortianalyzer/filter log.fortianalyzer/override-filter
log.fortianalyzer/override-setting log.fortianalyzer/setting log.fortianalyzer2/filter log.fortianalyzer2/override-filter log.fortianalyzer2/override-setting
log.fortianalyzer2/setting log.fortianalyzer3/filter log.fortianalyzer3/override-filter log.fortianalyzer3/override-setting log.fortianalyzer3/setting
log.fortiguard/filter log.fortiguard/override-filter log.fortiguard/override-setting log.fortiguard/setting log.memory/filter log.memory/global-setting
log.memory/setting log.null-device/filter log.null-device/setting log.syslogd/filter log.syslogd/override-filter log.syslogd/override-setting
log.syslogd/setting log.syslogd2/filter log.syslogd2/override-filter log.syslogd2/override-setting log.syslogd2/setting log.syslogd3/filter
log.syslogd3/override-filter log.syslogd3/override-setting log.syslogd3/setting log.syslogd4/filter log.syslogd4/override-filter log.syslogd4/override-setting
log.syslogd4/setting log.tacacs+accounting/filter log.tacacs+accounting/setting log.tacacs+accounting2/filter log.tacacs+accounting2/setting
log.tacacs+accounting3/filter log.tacacs+accounting3/setting log.webtrends/filter log.webtrends/setting log/custom-field log/custom-format log/eventfilter
log/gui-display log/setting log/threat-weight monitoring/np6-ipsec-engine monitoring/npu-hpe nsxt/service-chain nsxt/setting report/layout report/setting
router/access-list router/access-list6 router/aspath-list router/auth-path router/bfd router/bfd6 router/bgp router/community-list router/extcommunity-list
router/isis router/key-chain router/largecommunity-list router/multicast router/multicast-flow router/multicast6 router/multicast6-flow router/ospf
router/ospf6 router/policy router/policy6 router/prefix-list router/prefix-list6 router/rip router/ripng router/route-map router/setting router/static
router/static6 rule/fmwp rule/otdt rule/otvp sctp-filter/profile ssh-filter/profile switch-controller.acl/group switch-controller.acl/ingress
switch-controller.auto-config/custom switch-controller.auto-config/default switch-controller.auto-config/policy switch-controller.dsl/policy
switch-controller.initial-config/template switch-controller.initial-config/vlans switch-controller.ptp/interface-policy
switch-controller.ptp/profile switch-controller.qos/dot1p-map switch-controller.qos/ip-dscp-map switch-controller.qos/qos-policy
switch-controller.qos/queue-policy switch-controller.security-policy/802-1X switch-controller.security-policy/admin
switch-controller.security-policy/local-access switch-controller/802-1X-settings switch-controller/custom-command switch-controller/dynamic-port-policy
switch-controller/flow-tracking switch-controller/fortilink-settings switch-controller/global switch-controller/igmp-snooping
switch-controller/igmp-snooping-static-group switch-controller/ip-source-guard-log switch-controller/lldp-profile switch-controller/lldp-settings
switch-controller/location switch-controller/mac-policy switch-controller/managed-switch switch-controller/network-monitor-settings
switch-controller/quarantine switch-controller/remote-log switch-controller/sflow switch-controller/snmp-community switch-controller/snmp-sysinfo
switch-controller/snmp-trap-threshold switch-controller/snmp-user switch-controller/storm-control switch-controller/storm-control-policy
switch-controller/stp-instance switch-controller/stp-settings switch-controller/switch-group switch-controller/switch-interface-tag
switch-controller/switch-log switch-controller/switch-profile switch-controller/system switch-controller/traffic-policy switch-controller/traffic-sniffer
switch-controller/virtual-port-pool switch-controller/vlan-policy system.3g-modem/custom system.autoupdate/schedule system.autoupdate/tunneling
system.dhcp/server system.dhcp/template system.dhcp6/server system.lldp/network-policy system.npu-setting/prp system.replacemsg/admin
system.replacemsg/alertmail system.replacemsg/auth system.replacemsg/automation system.replacemsg/custom-message system.replacemsg/fortiguard-wf
system.replacemsg/ftp system.replacemsg/http system.replacemsg/icap system.replacemsg/mail system.replacemsg/nac-quar system.replacemsg/spam
system.replacemsg/sslvpn system.replacemsg/traffic-quota system.replacemsg/utm system.replacemsg/webproxy system.security-rating/controls
system.security-rating/settings system.snmp/community system.snmp/mib-view system.snmp/rmon-stat system.snmp/sysinfo system.snmp/user
system.wireless/ap-status system.wireless/settings system/accprofile system/acme system/admin system/affinity-interrupt system/affinity-packet-redistribution
system/alarm system/alias system/api-user system/app system/arp-table system/auto-install system/auto-scale system/auto-script system/automation-action
system/automation-condition system/automation-destination system/automation-stitch system/automation-trigger system/bypass system/cellular-data-plan
system/cellular-modem system/central-management system/cloud-service system/console system/csf system/custom-language system/cwmp system/ddns
system/dedicated-mgmt system/device-monitor-maclist system/device-status-monitor system/device-upgrade system/device-upgrade-exemptions system/digital-io
system/dnp3-proxy system/dns system/dns-database system/dns-server system/dns64 system/dscp-based-priority system/elbc system/email-server system/evpn
system/external-resource system/fabric-vpn system/federated-upgrade system/fips-cc system/fortidata system/fortiguard system/fortimq system/fortindr
system/fortisandbox system/fsso-polling system/ftm-push system/geneve system/geoip-override system/global system/gre-tunnel system/ha system/ha-monitor
system/health-check-fortiguard system/icond system/ike system/interface system/ipam system/ipip-tunnel system/ips system/ips-urlfilter-dns
system/ips-urlfilter-dns6 system/ipsec-aggregate system/ipv6-neighbor-cache system/ipv6-tunnel system/iscsi system/isf-queue-profile system/link-monitor
system/link-sync-group system/lte-modem system/mac-address-table system/management-tunnel system/mobile-tunnel system/modem system/mqtt-broker
system/mqtt-client system/nd-proxy system/netflow system/network-visibility system/ngfw-settings system/np6 system/np6xlite system/npu system/npu-post
system/npu-vlink system/ntp system/object-tagging system/openid-connect system/password-policy system/password-policy-guest-admin system/pcp-server
system/physical-switch system/pppoe-interface system/probe-response system/proxy-arp system/ptp system/replacemsg-group system/replacemsg-image
system/resource-limits system/saml system/sdn-connector system/sdn-proxy system/sdn-vpn system/sdwan system/serial-port system/session-helper
system/session-ttl system/settings system/sflow system/sit-tunnel system/smc-ntp system/sms-server system/sov-sase system/speed-test-schedule
system/speed-test-server system/speed-test-setting system/ssh-config system/sso-admin system/sso-forticloud-admin system/sso-fortigate-cloud-admin
system/standalone-cluster system/storage system/stp system/switch-interface system/theme system/timezone system/tos-based-priority system/vdom system/vdom-dns
system/vdom-exception system/vdom-link system/vdom-netflow system/vdom-property system/vdom-radius-server system/vdom-sflow system/vin-alarm
system/virtual-switch system/virtual-wire-pair system/vne-interface system/vpce system/vxlan system/wccp system/zone user/adgrp user/certificate
user/domain-controller user/exchange user/external-identity-provider user/fortitoken user/fsso user/fsso-polling user/group user/krb-keytab user/ldap
user/local user/nac-policy user/oidc user/password-policy user/peer user/peergrp user/pop3 user/quarantine user/radius user/saml user/scim
user/security-exempt-list user/setting user/tacacs+ videofilter/keyword videofilter/profile videofilter/youtube-key virtual-patch/profile voip/profile
vpn.certificate/ca vpn.certificate/crl vpn.certificate/hsm-local vpn.certificate/local vpn.certificate/ocsp-server vpn.certificate/remote
vpn.certificate/setting vpn.ipsec/concentrator vpn.ipsec/fec vpn.ipsec/forticlient vpn.ipsec/manualkey vpn.ipsec/manualkey-interface vpn.ipsec/phase1
vpn.ipsec/phase1-interface vpn.ipsec/phase2 vpn.ipsec/phase2-interface vpn.ssl.web/host-check-software vpn.ssl.web/portal vpn.ssl.web/realm
vpn.ssl.web/user-bookmark vpn.ssl.web/user-group-bookmark vpn.ssl/client vpn.ssl/settings vpn/kmip-server vpn/l2tp vpn/pptp vpn/qkd waf/main-class waf/profile
waf/signature waf/sub-class wanopt/auth-group wanopt/cache-service wanopt/content-delivery-network-rule wanopt/peer wanopt/profile wanopt/remote-storage
wanopt/settings wanopt/webcache web-proxy/debug-url web-proxy/explicit web-proxy/fast-fallback web-proxy/forward-server web-proxy/forward-server-group
web-proxy/global web-proxy/isolator-server web-proxy/profile web-proxy/url-match web-proxy/wisp webfilter/content webfilter/content-header
webfilter/fortiguard webfilter/ftgd-local-cat webfilter/ftgd-local-rating webfilter/ftgd-local-risk webfilter/ftgd-risk-level
webfilter/ips-urlfilter-cache-setting webfilter/ips-urlfilter-setting webfilter/ips-urlfilter-setting6 webfilter/override webfilter/profile
webfilter/search-engine webfilter/urlfilter wireless-controller.hotspot20/anqp-3gpp-cellular wireless-controller.hotspot20/anqp-ip-address-type
wireless-controller.hotspot20/anqp-nai-realm wireless-controller.hotspot20/anqp-network-auth-type wireless-controller.hotspot20/anqp-roaming-consortium
wireless-controller.hotspot20/anqp-venue-name wireless-controller.hotspot20/anqp-venue-url wireless-controller.hotspot20/h2qp-advice-of-charge
wireless-controller.hotspot20/h2qp-conn-capability wireless-controller.hotspot20/h2qp-operator-name wireless-controller.hotspot20/h2qp-osu-provider
wireless-controller.hotspot20/h2qp-osu-provider-nai wireless-controller.hotspot20/h2qp-terms-and-conditions wireless-controller.hotspot20/h2qp-wan-metric
wireless-controller.hotspot20/hs-profile wireless-controller.hotspot20/icon wireless-controller.hotspot20/qos-map wireless-controller/access-control-list
wireless-controller/ap-status wireless-controller/apcfg-profile wireless-controller/arrp-profile wireless-controller/ble-profile
wireless-controller/bonjour-profile wireless-controller/global wireless-controller/inter-controller wireless-controller/log wireless-controller/lw-profile
wireless-controller/mpsk-profile wireless-controller/nac-profile wireless-controller/qos-profile wireless-controller/region wireless-controller/setting
wireless-controller/snmp wireless-controller/ssid-policy wireless-controller/syslog-profile wireless-controller/timers wireless-controller/vap
wireless-controller/vap-group wireless-controller/wag-profile wireless-controller/wids-profile wireless-controller/wtp wireless-controller/wtp-group
wireless-controller/wtp-profile ztna/connector-edge ztna/destination ztna/reverse-connector ztna/service-connector ztna/traffic-forward-proxy
ztna/traffic-forward-proxy-reverse-service ztna/web-portal ztna/web-portal-bookmark ztna/web-proxy`)
