package syswin

import (
	"fmt"

	"wgplus-win/internal/config"
)

// TrayStrings holds localized context menu and tooltip copy for one language.
type TrayStrings struct {
	Open             string
	Connect          string
	Disconnect       string
	CancelConnection string
	SwitchServer     string
	AttachClient     string
	CopyLink         string
	Quit             string
	RunningTag       string
	PingUnit         string
	TipDisconnected  string
	TipConnecting    string
	TipConnected     string
	TipConnectedName string
	TipHandshake     string
	TipKillSwitch    string
}

var trayStringsByLang = map[string]TrayStrings{
	"en": {
		Open:             "Open WireGuard Plus",
		Connect:          "Connect Tunnel",
		Disconnect:       "Disconnect Tunnel",
		CancelConnection: "Cancel Connection",
		SwitchServer:     "Switch Server",
		AttachClient:     "Attach to Telegram Client",
		CopyLink:         "Copy tg://socks Link",
		Quit:             "Quit",
		RunningTag:       "[Running]",
		PingUnit:         "ms",
		TipDisconnected:  "WireGuard Plus - Disconnected",
		TipConnecting:    "WireGuard Plus - Connecting...",
		TipConnected:     "WireGuard Plus - Connected",
		TipConnectedName: "WireGuard Plus - %s",
		TipHandshake:     "WireGuard Plus - Establishing handshake...",
		TipKillSwitch:    "WireGuard Plus - Kill Switch Guard",
	},
	"ar": {
		Open:             "فتح نفق وايرجارد بلس",
		Connect:          "تشغيل النفق",
		Disconnect:       "قطع الاتصال",
		CancelConnection: "إلغاء الاتصال",
		SwitchServer:     "تبديل الخادم",
		AttachClient:     "ربط مع تطبيق تيليجرام",
		CopyLink:         "نسخ رابط البروكسي المحلي",
		Quit:             "خروج",
		RunningTag:       "[يعمل]",
		PingUnit:         "مللي ثانية",
		TipDisconnected:  "نفق وايرجارد بلس - متوقف",
		TipConnecting:    "نفق وايرجارد بلس - جارٍ الاتصال...",
		TipConnected:     "نفق وايرجارد بلس - متصل",
		TipConnectedName: "نفق وايرجارد بلس - %s",
		TipHandshake:     "نفق وايرجارد بلس - جارٍ إتمام المصافحة...",
		TipKillSwitch:    "نفق وايرجارد بلس - مانع التسريب نشط",
	},
	"ru": {
		Open:             "Открыть WireGuard Plus",
		Connect:          "Подключить туннель",
		Disconnect:       "Отключить туннель",
		CancelConnection: "Отмена подключения",
		SwitchServer:     "Сменить сервер",
		AttachClient:     "Подключить к Telegram",
		CopyLink:         "Копировать ссылку tg://socks",
		Quit:             "Выход",
		RunningTag:       "[Запущен]",
		PingUnit:         "мс",
		TipDisconnected:  "WireGuard Plus - Отключён",
		TipConnecting:    "WireGuard Plus - Подключение...",
		TipConnected:     "WireGuard Plus - Подключён",
		TipConnectedName: "WireGuard Plus - %s",
		TipHandshake:     "WireGuard Plus - Установка рукопожатия...",
		TipKillSwitch:    "WireGuard Plus - Защита от утечек",
	},
	"fa": {
		Open:             "باز کردن وایرگارد پلاس",
		Connect:          "اتصال تونل",
		Disconnect:       "قطع تونل",
		CancelConnection: "لغو اتصال",
		SwitchServer:     "تغییر سرور",
		AttachClient:     "اتصال به کلاینت تلگرام",
		CopyLink:         "کپی لینک پروکسی محلی",
		Quit:             "خروج",
		RunningTag:       "[در حال اجرا]",
		PingUnit:         "م.ث",
		TipDisconnected:  "وایرگارد پلاس - قطع است",
		TipConnecting:    "وایرگارد پلاس - در حال اتصال...",
		TipConnected:     "وایرگارد پلاس - متصل",
		TipConnectedName: "وایرگارد پلاس - %s",
		TipHandshake:     "وایرگارد پلاس - در حال برقراری دست‌تکانی...",
		TipKillSwitch:    "وایرگارد پلاس - محافظت در برابر نشت",
	},
	"zh-CN": {
		Open:             "打开 WireGuard Plus",
		Connect:          "连接隧道",
		Disconnect:       "断开隧道",
		CancelConnection: "取消连接",
		SwitchServer:     "切换服务器",
		AttachClient:     "附加到 Telegram 客户端",
		CopyLink:         "复制 tg://socks 链接",
		Quit:             "退出",
		RunningTag:       "[运行中]",
		PingUnit:         "ms",
		TipDisconnected:  "WireGuard Plus - 已断开",
		TipConnecting:    "WireGuard Plus - 正在连接...",
		TipConnected:     "WireGuard Plus - 已连接",
		TipConnectedName: "WireGuard Plus - %s",
		TipHandshake:     "WireGuard Plus - 正在建立握手...",
		TipKillSwitch:    "WireGuard Plus - 断网保护已激活",
	},
	"zh-TW": {
		Open:             "開啟 WireGuard Plus",
		Connect:          "連線通道",
		Disconnect:       "中斷通道",
		CancelConnection: "取消連線",
		SwitchServer:     "切換伺服器",
		AttachClient:     "附加至 Telegram 用戶端",
		CopyLink:         "複製 tg://socks 連結",
		Quit:             "結束",
		RunningTag:       "[執行中]",
		PingUnit:         "ms",
		TipDisconnected:  "WireGuard Plus - 已中斷",
		TipConnecting:    "WireGuard Plus - 正在連線...",
		TipConnected:     "WireGuard Plus - 已連線",
		TipConnectedName: "WireGuard Plus - %s",
		TipHandshake:     "WireGuard Plus - 正在建立交握...",
		TipKillSwitch:    "WireGuard Plus - 斷線保護已啟用",
	},
}

// GetTrayStrings returns localized tray copy with deterministic fallback to English.
func GetTrayStrings(lang string) TrayStrings {
	code := config.NormalizeLanguage(lang)
	if s, ok := trayStringsByLang[code]; ok {
		return s
	}
	return trayStringsByLang["en"]
}

// FormatTrayTooltip formats the Windows notification-area tooltip for the given state.
func FormatTrayTooltip(lang string, vis TrayVisualState, activeName string) string {
	s := GetTrayStrings(lang)
	switch vis {
	case TrayConnecting:
		return s.TipConnecting
	case TrayConnected:
		if activeName != "" {
			return fmt.Sprintf(s.TipConnectedName, activeName)
		}
		return s.TipConnected
	case TrayKillSwitch:
		return s.TipKillSwitch
	default:
		return s.TipDisconnected
	}
}

// FormatTrayHandshakeTooltip formats the tooltip while the tunnel awaits its first healthy handshake.
func FormatTrayHandshakeTooltip(lang string) string {
	return GetTrayStrings(lang).TipHandshake
}
