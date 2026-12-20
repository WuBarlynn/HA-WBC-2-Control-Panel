module ha-wbc-console

go 1.26.0

require (
	github.com/brutella/hap v0.0.35
	github.com/skip2/go-qrcode v0.0.0-20200617195104-da1b6568686e
)

require (
	github.com/brutella/dnssd v1.2.14 // indirect
	github.com/go-chi/chi v1.5.4 // indirect
	github.com/miekg/dns v1.1.61 // indirect
	github.com/tadglines/go-pkgs v0.0.0-20210623144937-b983b20f54f9 // indirect
	github.com/vishvananda/netlink v1.2.1-beta.2 // indirect
	github.com/vishvananda/netns v0.0.0-20200728191858-db3c7e526aae // indirect
	github.com/xiam/to v0.0.0-20200126224905-d60d31e03561 // indirect
	golang.org/x/crypto v0.58.0 // indirect
	golang.org/x/mod v0.41.0 // indirect
	golang.org/x/net v0.61.0 // indirect
	golang.org/x/sync v0.24.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	golang.org/x/tools v0.51.0 // indirect
	gopkg.in/Regis24GmbH/go-diacritics.v2 v2.0.3 // indirect
)

// 修复：网卡重配（如 OpenWrt 开机时的 netifd reload）会清掉 mDNS 组播成员，
// 这里使用本地补丁版 dnssd，在链路变化和定时任务中重新加入组播组。
replace github.com/brutella/dnssd => ./third_party/dnssd
