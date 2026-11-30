//go:build windows

// mtr4win is a native Windows desktop application. Win32 is used directly so
// distribution needs neither a web runtime nor an administrator-installed driver.
package main

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"mtr4win/internal/analysis"
	"mtr4win/internal/model"
	"mtr4win/internal/report"
	"mtr4win/internal/trace"
)

const (
	wmDestroy        = 0x0002
	wmSize           = 0x0005
	wmPaint          = 0x000F
	wmClose          = 0x0010
	wmEraseBkgnd     = 0x0014
	wmGetMinMaxInfo  = 0x0024
	wmDrawItem       = 0x002B
	wmNotify         = 0x004E
	wmCommand        = 0x0111
	wmCtlColorEdit   = 0x0133
	wmCtlColorStatic = 0x0138
	wmDPICHanged     = 0x02E0
	wmUpdate         = 0x8001
	wsChild          = 0x40000000
	wsVisible        = 0x10000000
	wsTabStop        = 0x00010000
	wsBorder         = 0x00800000
	wsVScroll        = 0x00200000
	wmSetFont        = 0x0030
	lvmFirst         = 0x1000
	cbAddString      = 0x0143
	cbGetCurSel      = 0x0147
	cbSetCurSel      = 0x014E
	buttonStart      = 101
	buttonStop       = 102
	buttonCopy       = 103
	buttonSave       = 104
	buttonJSON       = 105
	buttonAbout      = 106
	buttonDemo       = 108
	buttonDetails    = 109
	controlTarget    = 201
	controlFamily    = 202
	controlRounds    = 203
	controlMaxHops   = 204
	controlTimeout   = 205
	controlInterval  = 206
	controlTCP       = 207
	controlPort      = 208
	controlDNS       = 209
)

var (
	user32              = syscall.NewLazyDLL("user32.dll")
	gdi32               = syscall.NewLazyDLL("gdi32.dll")
	kernel32            = syscall.NewLazyDLL("kernel32.dll")
	comctl32            = syscall.NewLazyDLL("comctl32.dll")
	comdlg32            = syscall.NewLazyDLL("comdlg32.dll")
	uxtheme             = syscall.NewLazyDLL("uxtheme.dll")
	registerClass       = user32.NewProc("RegisterClassExW")
	createWindow        = user32.NewProc("CreateWindowExW")
	defWindowProc       = user32.NewProc("DefWindowProcW")
	getMessage          = user32.NewProc("GetMessageW")
	translateMessage    = user32.NewProc("TranslateMessage")
	dispatchMessage     = user32.NewProc("DispatchMessageW")
	isDialogMessage     = user32.NewProc("IsDialogMessageW")
	sendMessage         = user32.NewProc("SendMessageW")
	postMessage         = user32.NewProc("PostMessageW")
	showWindow          = user32.NewProc("ShowWindow")
	updateWindow        = user32.NewProc("UpdateWindow")
	moveWindow          = user32.NewProc("MoveWindow")
	enableWindow        = user32.NewProc("EnableWindow")
	setWindowText       = user32.NewProc("SetWindowTextW")
	getWindowText       = user32.NewProc("GetWindowTextW")
	getWindowTextLength = user32.NewProc("GetWindowTextLengthW")
	getClientRect       = user32.NewProc("GetClientRect")
	invalidateRect      = user32.NewProc("InvalidateRect")
	beginPaint          = user32.NewProc("BeginPaint")
	endPaint            = user32.NewProc("EndPaint")
	fillRect            = user32.NewProc("FillRect")
	drawText            = user32.NewProc("DrawTextW")
	messageBox          = user32.NewProc("MessageBoxW")
	setFocus            = user32.NewProc("SetFocus")
	loadCursor          = user32.NewProc("LoadCursorW")
	loadIcon            = user32.NewProc("LoadIconW")
	getModuleHandle     = kernel32.NewProc("GetModuleHandleW")
	createSolidBrush    = gdi32.NewProc("CreateSolidBrush")
	deleteObject        = gdi32.NewProc("DeleteObject")
	createFont          = gdi32.NewProc("CreateFontW")
	selectObject        = gdi32.NewProc("SelectObject")
	setTextColor        = gdi32.NewProc("SetTextColor")
	setBkColor          = gdi32.NewProc("SetBkColor")
	setBkMode           = gdi32.NewProc("SetBkMode")
	roundRect           = gdi32.NewProc("RoundRect")
	createPen           = gdi32.NewProc("CreatePen")
	drawFocusRect       = user32.NewProc("DrawFocusRect")
)

type point struct{ X, Y int32 }
type rect struct{ Left, Top, Right, Bottom int32 }
type wndClassEx struct {
	Size, Style                        uint32
	WndProc                            uintptr
	ClsExtra, WndExtra                 int32
	Instance, Icon, Cursor, Background uintptr
	MenuName, ClassName                *uint16
	IconSmall                          uintptr
}
type message struct {
	Window         uintptr
	Message        uint32
	WParam, LParam uintptr
	Time           uint32
	Point          point
	Private        uint32
}
type paintStruct struct {
	DC                 uintptr
	Erase              int32
	Paint              rect
	Restore, IncUpdate int32
	Reserved           [32]byte
}
type minMaxInfo struct{ Reserved, MaxSize, MaxPosition, MinTrackSize, MaxTrackSize point }
type drawItemStruct struct {
	CtlType, CtlID, ItemID, ItemAction, ItemState uint32
	Window, DC                                    uintptr
	Bounds                                        rect
	ItemData                                      uintptr
}
type nmhdr struct {
	From, ID uintptr
	Code     uint32
}
type nmCustomDraw struct {
	Header nmhdr
	Stage  uint32
	DC     uintptr
	Bounds rect
	Item   uintptr
	State  uint32
	Param  uintptr
}
type nmLVCustomDraw struct {
	Draw                                   nmCustomDraw
	Text, Background                       uint32
	SubItem                                int32
	ItemType                               uint32
	Face                                   uint32
	IconEffect, IconPhase, PartID, StateID int32
	TextRect                               rect
	Align                                  uint32
}
type lvColumn struct {
	Mask                                                               uint32
	Format, Width                                                      int32
	Text                                                               *uint16
	TextMax, SubItem, Image, Order, MinWidth, DefaultWidth, IdealWidth int32
}
type lvItem struct {
	Mask             uint32
	Item, SubItem    int32
	State, StateMask uint32
	Text             *uint16
	TextMax, Image   int32
	Param            uintptr
	Indent, GroupID  int32
	Columns          uint32
	ColumnPtr        *uint32
	ColumnFormat     *int32
	Group            int32
}
type openFileName struct {
	Size                         uint32
	Owner, Instance              uintptr
	Filter, CustomFilter         *uint16
	MaxCustomFilter, FilterIndex uint32
	File                         *uint16
	MaxFile                      uint32
	FileTitle                    *uint16
	MaxFileTitle                 uint32
	InitialDir, Title            *uint16
	Flags                        uint32
	FileOffset, FileExtension    uint16
	DefaultExtension             *uint16
	CustomData, Hook             uintptr
	TemplateName                 *uint16
	Reserved                     uintptr
	ReservedWord, FlagsEx        uint32
}

type uiEvent struct {
	Run      int
	Snapshot model.Snapshot
}
type application struct {
	window                      uintptr
	controls                    map[int]uintptr
	list, details               uintptr
	fonts                       [5]uintptr
	brushBackground, brushWhite uintptr
	dpi                         int
	width, height               int
	snapshot                    model.Snapshot
	analysis                    model.Analysis
	rows                        []model.HopStats
	tableTCP                    bool
	cancel                      context.CancelFunc
	updates                     chan uiEvent
	runID                       int
	running                     bool
	status                      string
	demoIndex                   int
}

var app *application

func u16(s string) *uint16     { p, _ := syscall.UTF16PtrFromString(s); return p }
func rgb(r, g, b byte) uintptr { return uintptr(r) | uintptr(g)<<8 | uintptr(b)<<16 }

var (
	colorBackground = rgb(244, 247, 250)
	colorWhite      = rgb(255, 255, 255)
	colorText       = rgb(22, 38, 51)
	colorMuted      = rgb(99, 115, 128)
	colorTeal       = rgb(0, 115, 110)
	colorBorder     = rgb(222, 230, 235)
	colorAmber      = rgb(153, 95, 10)
	colorRed        = rgb(166, 42, 48)
)

func main() {
	runtime.LockOSThread()
	// All dynamically loaded system DLLs are resolved only from System32.
	if p := kernel32.NewProc("SetDefaultDllDirectories"); p.Find() == nil {
		p.Call(0x00000800)
	}
	// All HWNDs and their message pump stay on the creating OS thread.
	if p := user32.NewProc("SetProcessDpiAwarenessContext"); p.Find() == nil {
		p.Call(^uintptr(3))
	}
	initControls := struct{ Size, Classes uint32 }{8, 1}
	comctl32.NewProc("InitCommonControlsEx").Call(uintptr(unsafe.Pointer(&initControls)))
	instance, _, _ := getModuleHandle.Call(0)
	cursor, _, _ := loadCursor.Call(0, 32512)
	icon, _, _ := loadIcon.Call(instance, 1)
	if icon == 0 {
		icon, _, _ = loadIcon.Call(0, 32512)
	}
	app = &application{controls: map[int]uintptr{}, dpi: 96, updates: make(chan uiEvent, 4), status: "Ready · enter a hostname or IP address"}
	if p := user32.NewProc("GetDpiForSystem"); p.Find() == nil {
		if d, _, _ := p.Call(); d > 0 {
			app.dpi = int(d)
		}
	}
	app.brushBackground, _, _ = createSolidBrush.Call(colorBackground)
	app.brushWhite, _, _ = createSolidBrush.Call(colorWhite)
	defer deleteObject.Call(app.brushBackground)
	defer deleteObject.Call(app.brushWhite)
	className := u16("MTR4WIN.Main.1")
	wc := wndClassEx{Style: 3, WndProc: syscall.NewCallback(windowProc), Instance: instance, Cursor: cursor, Icon: icon, IconSmall: icon, Background: app.brushBackground, ClassName: className}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if atom, _, err := registerClass.Call(uintptr(unsafe.Pointer(&wc))); atom == 0 {
		fatal(fmt.Sprint("Cannot register window: ", err))
		return
	}
	initialWidth, initialHeight := app.scale(1240), app.scale(900)
	var workArea rect
	if ok, _, _ := user32.NewProc("SystemParametersInfoW").Call(0x0030, 0, uintptr(unsafe.Pointer(&workArea)), 0); ok != 0 {
		initialWidth = min(initialWidth, int(workArea.Right-workArea.Left))
		initialHeight = min(initialHeight, int(workArea.Bottom-workArea.Top))
	}
	window, _, err := createWindow.Call(0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(u16("mtr4win — network diagnostics"))), 0x00CF0000|0x02000000, 0x80000000, 0x80000000, uintptr(initialWidth), uintptr(initialHeight), 0, 0, instance, 0)
	if window == 0 {
		fatal(fmt.Sprint("Cannot create window: ", err))
		return
	}
	app.window = window
	if p := user32.NewProc("GetDpiForWindow"); p.Find() == nil {
		if d, _, _ := p.Call(window); d > 0 {
			app.dpi = int(d)
		}
	}
	app.makeFonts()
	app.createControls(instance)
	app.layout()
	showWindow.Call(window, 5)
	updateWindow.Call(window)
	setFocus.Call(app.controls[controlTarget])
	for _, arg := range os.Args[1:] {
		if arg == "--demo" {
			app.loadDemo()
		}
	}
	var msg message
	for {
		result, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(result) <= 0 {
			break
		}
		// Enter starts a trace only from the destination field; standard dialog
		// keyboard handling keeps Tab/Shift+Tab and button activation accessible.
		if msg.Message == 0x0100 && msg.WParam == 13 && msg.Window == app.controls[controlTarget] {
			app.start()
			continue
		}
		if handled, _, _ := isDialogMessage.Call(window, uintptr(unsafe.Pointer(&msg))); handled != 0 {
			continue
		}
		translateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		dispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
	}
	for _, f := range app.fonts {
		if f != 0 {
			deleteObject.Call(f)
		}
	}
}

func fatal(s string) {
	messageBox.Call(0, uintptr(unsafe.Pointer(u16(s))), uintptr(unsafe.Pointer(u16("mtr4win"))), 0x10)
}

func windowProc(hwnd uintptr, msg uint32, wparam, lparam uintptr) uintptr {
	if app == nil {
		v, _, _ := defWindowProc.Call(hwnd, uintptr(msg), wparam, lparam)
		return v
	}
	switch msg {
	case wmDestroy:
		if app.cancel != nil {
			app.cancel()
		}
		user32.NewProc("PostQuitMessage").Call(0)
		return 0
	case wmClose:
		if app.cancel != nil {
			app.cancel()
		}
		user32.NewProc("DestroyWindow").Call(hwnd)
		return 0
	case wmSize:
		if app.window != 0 {
			app.layout()
		}
		return 0
	case wmGetMinMaxInfo:
		m := (*minMaxInfo)(unsafe.Pointer(lparam))
		m.MinTrackSize = point{int32(app.scale(860)), int32(app.scale(680))}
		return 0
	case wmDPICHanged:
		app.dpi = int(wparam & 0xFFFF)
		app.makeFonts()
		app.applyFonts()
		r := (*rect)(unsafe.Pointer(lparam))
		user32.NewProc("SetWindowPos").Call(hwnd, 0, uintptr(r.Left), uintptr(r.Top), uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), 0x0014)
		app.layout()
		return 0
	case wmPaint:
		app.paint(hwnd)
		return 0
	case wmEraseBkgnd:
		return 1
	case wmCtlColorEdit, wmCtlColorStatic:
		setTextColor.Call(wparam, colorText)
		setBkColor.Call(wparam, colorWhite)
		return app.brushWhite
	case wmDrawItem:
		app.paintButton((*drawItemStruct)(unsafe.Pointer(lparam)))
		return 1
	case wmNotify:
		h := (*nmhdr)(unsafe.Pointer(lparam))
		if h.From == app.list && int32(h.Code) == -12 {
			d := (*nmLVCustomDraw)(unsafe.Pointer(lparam))
			if d.Draw.Stage == 1 {
				return 0x20
			}
			if d.Draw.Stage == 0x10001 {
				d.Text = uint32(colorText)
				if int(d.Draw.Item)%2 == 0 {
					d.Background = uint32(colorWhite)
				} else {
					d.Background = uint32(rgb(248, 250, 252))
				}
				if int(d.Draw.Item) < len(app.rows) {
					h := app.rows[d.Draw.Item]
					if h.LocalErrors > 0 || h.Unreachable > 0 {
						d.Text = uint32(colorRed)
					} else if h.LastTCPStatus == "refused" {
						d.Text = uint32(colorAmber)
					} else if h.Sent > 0 && h.Received == 0 {
						d.Text = uint32(colorMuted)
					}
				}
				return 0
			}
		}
	case wmCommand:
		if (wparam>>16)&0xFFFF == 0 {
			app.command(int(wparam & 0xFFFF))
		}
		return 0
	case wmUpdate:
		app.drainUpdates()
		return 0
	}
	v, _, _ := defWindowProc.Call(hwnd, uintptr(msg), wparam, lparam)
	return v
}

func (a *application) scale(v int) int { return v * a.dpi / 96 }
func (a *application) makeFonts() {
	oldFonts := a.fonts
	// Body, heading, section heading, monospace and small caption.
	sizes := []int{15, 30, 18, 14, 13}
	weights := []int{400, 700, 600, 400, 400}
	for i, size := range sizes {
		family := "Segoe UI"
		if i == 3 {
			family = "Consolas"
		}
		h, _, _ := createFont.Call(uintptr(int64(-a.scale(size))), 0, 0, 0, uintptr(weights[i]), 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(u16(family))))
		a.fonts[i] = h
	}
	// Install replacements before deleting any font selected by child controls.
	a.applyFonts()
	for _, f := range oldFonts {
		if f != 0 {
			deleteObject.Call(f)
		}
	}
}
func (a *application) control(instance uintptr, class, text string, style uintptr, id int) uintptr {
	h, _, err := createWindow.Call(0, uintptr(unsafe.Pointer(u16(class))), uintptr(unsafe.Pointer(u16(text))), wsChild|wsVisible|style, 0, 0, 1, 1, a.window, uintptr(id), instance, 0)
	if h == 0 {
		fatal(fmt.Sprintf("Cannot create %s control: %v", class, err))
	}
	if id != 0 {
		a.controls[id] = h
	}
	sendMessage.Call(h, wmSetFont, a.fonts[0], 1)
	return h
}
func (a *application) createControls(instance uintptr) {
	a.control(instance, "EDIT", "", wsBorder|wsTabStop|0x0080, controlTarget)
	sendMessage.Call(a.controls[controlTarget], 0x00C5, 253, 0) // EM_SETLIMITTEXT
	sendMessage.Call(a.controls[controlTarget], 0x1501, 1, uintptr(unsafe.Pointer(u16("example.com or 2001:db8::1"))))
	a.control(instance, "BUTTON", "&Resolve DNS", wsTabStop|3, controlDNS)
	sendMessage.Call(a.controls[controlDNS], 0x00F1, 1, 0) // BM_SETCHECK, BST_CHECKED
	a.control(instance, "COMBOBOX", "", wsTabStop|wsVScroll|3, controlFamily)
	a.addCombo(controlFamily, []string{"Auto", "IPv4", "IPv6"}, 0)
	a.control(instance, "COMBOBOX", "", wsTabStop|wsVScroll|3, controlRounds)
	a.addCombo(controlRounds, []string{"100 rounds", "300 rounds", "Continuous"}, 0)
	for _, b := range []struct {
		id   int
		text string
	}{{buttonStart, "Start trace"}, {buttonStop, "Stop"}, {buttonCopy, "Copy report"}, {buttonSave, "Save TXT"}, {buttonJSON, "Save JSON"}, {buttonAbout, "About"}, {buttonDemo, "Example"}, {buttonDetails, "How to read this"}} {
		a.control(instance, "BUTTON", b.text, wsTabStop|0x000B, b.id)
	}
	for _, f := range []struct {
		id   int
		text string
	}{{controlMaxHops, "30"}, {controlTimeout, "1000"}, {controlInterval, "1000"}, {controlPort, "443"}} {
		h := a.control(instance, "EDIT", f.text, wsBorder|wsTabStop|0x2000|0x0080, f.id)
		sendMessage.Call(h, 0x00C5, 5, 0)
	}
	a.control(instance, "BUTTON", "TCP MTR (admin)", wsTabStop|3, controlTCP)
	a.list = a.control(instance, "SysListView32", "", wsBorder|wsTabStop|0x0001|0x0004|0x0008, 0)
	sendMessage.Call(a.list, lvmFirst+54, 0, 0x00000020|0x00010000) // full row / double buffered
	sendMessage.Call(a.list, lvmFirst+1, 0, colorWhite)
	sendMessage.Call(a.list, lvmFirst+38, 0, colorWhite)
	uxtheme.NewProc("SetWindowTheme").Call(a.list, uintptr(unsafe.Pointer(u16("Explorer"))), 0)
	for i, name := range tableColumns(false) {
		col := lvColumn{Mask: 1 | 2 | 4, Width: 80, Text: u16(name)}
		if i >= 3 && i <= 9 {
			col.Format = 1
		}
		sendMessage.Call(a.list, lvmFirst+97, uintptr(i), uintptr(unsafe.Pointer(&col)))
	}
	a.details = a.control(instance, "EDIT", "", wsVScroll|wsTabStop|0x0004|0x0040|0x0800, 0)
	sendMessage.Call(a.details, 0x00C5, 200000, 0)
	a.applyFonts()
	a.setRunning(false)
	setWindowText.Call(a.details, uintptr(unsafe.Pointer(u16("Start a trace to see an evidence-based interpretation.\r\n\r\nThe destination is tested independently. A silent intermediate router is not automatically a broken router.\r\n\r\nEverything is processed on this PC. No accounts, telemetry or report uploads."))))
}
func (a *application) applyFonts() {
	for _, h := range a.controls {
		sendMessage.Call(h, wmSetFont, a.fonts[0], 1)
	}
	if a.list != 0 {
		sendMessage.Call(a.list, wmSetFont, a.fonts[3], 1)
	}
	if a.details != 0 {
		sendMessage.Call(a.details, wmSetFont, a.fonts[0], 1)
	}
}
func (a *application) addCombo(id int, values []string, selected int) {
	for _, v := range values {
		sendMessage.Call(a.controls[id], cbAddString, 0, uintptr(unsafe.Pointer(u16(v))))
	}
	sendMessage.Call(a.controls[id], cbSetCurSel, uintptr(selected), 0)
}
func (a *application) place(h uintptr, x, y, w, hgt int) {
	moveWindow.Call(h, uintptr(a.scale(x)), uintptr(a.scale(y)), uintptr(a.scale(w)), uintptr(a.scale(hgt)), 1)
}
func (a *application) layout() {
	var r rect
	getClientRect.Call(a.window, uintptr(unsafe.Pointer(&r)))
	a.width = int(r.Right) * 96 / a.dpi
	a.height = int(r.Bottom) * 96 / a.dpi
	w := a.width
	if a.list == 0 {
		return
	}
	a.place(a.controls[buttonAbout], w-108, 25, 80, 32)
	a.place(a.controls[buttonDemo], w-220, 25, 100, 32)
	a.place(a.controls[controlTarget], 44, 128, w-580, 34)
	a.place(a.controls[controlDNS], w-680, 102, 144, 24)
	a.place(a.controls[controlFamily], w-520, 128, 92, 160)
	a.place(a.controls[controlRounds], w-414, 128, 132, 160)
	a.place(a.controls[buttonStart], w-268, 126, 140, 38)
	a.place(a.controls[buttonStop], w-116, 126, 72, 38)
	a.place(a.controls[controlMaxHops], 120, 184, 48, 28)
	a.place(a.controls[controlTimeout], 250, 184, 65, 28)
	a.place(a.controls[controlInterval], 417, 184, 65, 28)
	a.place(a.controls[controlTCP], 510, 184, 186, 28)
	a.place(a.controls[controlPort], 700, 184, 65, 28)
	analysisTop, analysisHeight := a.analysisBounds()
	a.place(a.list, 28, 362, w-56, max(42, analysisTop-378))
	a.place(a.controls[buttonCopy], w-378, 316, 126, 32)
	a.place(a.controls[buttonSave], w-242, 316, 102, 32)
	a.place(a.controls[buttonJSON], w-130, 316, 102, 32)
	a.place(a.controls[buttonDetails], w-204, analysisTop+14, 160, 28)
	a.place(a.details, 44, analysisTop+54, w-88, analysisHeight-70)
	widths := []int{46, 300, 78, 85, 60, 70, 70, 70, 76, 76, 180}
	remaining := a.scale(w - 80)
	for i := 0; i < 10; i++ {
		pw := a.scale(widths[i])
		sendMessage.Call(a.list, lvmFirst+30, uintptr(i), uintptr(pw))
		remaining -= pw
	}
	if remaining < a.scale(170) {
		remaining = a.scale(170)
	}
	sendMessage.Call(a.list, lvmFirst+30, 10, uintptr(remaining))
	invalidateRect.Call(a.window, 0, 1)
}

func (a *application) analysisBounds() (int, int) {
	height := 210
	if a.height < 760 {
		height = 170
	}
	if a.height < 690 {
		height = 146
	}
	return a.height - height - 48, height
}

func (a *application) drawString(dc uintptr, text string, x, y, w, h int, font int, color uintptr, flags uint32) {
	old, _, _ := selectObject.Call(dc, a.fonts[font])
	defer selectObject.Call(dc, old)
	setTextColor.Call(dc, color)
	setBkMode.Call(dc, 1)
	r := rect{int32(a.scale(x)), int32(a.scale(y)), int32(a.scale(x + w)), int32(a.scale(y + h))}
	drawText.Call(dc, uintptr(unsafe.Pointer(u16(text))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), uintptr(flags|0x0800))
}
func rounded(dc uintptr, r rect, fill, border uintptr, radius int) {
	b, _, _ := createSolidBrush.Call(fill)
	p, _, _ := createPen.Call(0, 1, border)
	oldB, _, _ := selectObject.Call(dc, b)
	oldP, _, _ := selectObject.Call(dc, p)
	roundRect.Call(dc, uintptr(r.Left), uintptr(r.Top), uintptr(r.Right), uintptr(r.Bottom), uintptr(radius), uintptr(radius))
	selectObject.Call(dc, oldB)
	selectObject.Call(dc, oldP)
	deleteObject.Call(b)
	deleteObject.Call(p)
}
func (a *application) card(dc uintptr, x, y, w, h int, fill uintptr) {
	rounded(dc, rect{int32(a.scale(x)), int32(a.scale(y)), int32(a.scale(x + w)), int32(a.scale(y + h))}, fill, colorBorder, a.scale(12))
}
func (a *application) paint(hwnd uintptr) {
	var ps paintStruct
	dc, _, _ := beginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
	defer endPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
	var r rect
	getClientRect.Call(hwnd, uintptr(unsafe.Pointer(&r)))
	fillRect.Call(dc, uintptr(unsafe.Pointer(&r)), a.brushBackground)
	w, h := a.width, a.height
	a.card(dc, 28, 24, 42, 42, colorTeal)
	a.drawString(dc, "m", 28, 24, 42, 40, 1, colorWhite, 0x25)
	a.drawString(dc, "mtr4win", 84, 19, 270, 42, 1, colorText, 0x20)
	a.drawString(dc, "Network diagnostics, interpreted.", 85, 60, 430, 22, 4, colorMuted, 0x20)
	a.card(dc, 28, 96, w-56, 132, colorWhite)
	a.drawString(dc, "DESTINATION", 44, 106, 300, 20, 4, colorMuted, 0x20)
	a.drawString(dc, "IP FAMILY", w-520, 106, 92, 20, 4, colorMuted, 0x20)
	a.drawString(dc, "DURATION", w-414, 106, 132, 20, 4, colorMuted, 0x20)
	a.drawString(dc, "Max hops", 44, 188, 75, 22, 4, colorMuted, 0x20)
	a.drawString(dc, "Timeout ms", 178, 188, 80, 22, 4, colorMuted, 0x20)
	a.drawString(dc, "Interval ms", 330, 188, 85, 22, 4, colorMuted, 0x20)
	cardW := (w - 80) / 3
	for i := 0; i < 3; i++ {
		a.card(dc, 28+i*(cardW+12), 244, cardW, 60, colorWhite)
	}
	endpoint := "—"
	delay := "—"
	samples := "0 / 100"
	d := a.snapshot.Destination
	if d.Sent > 0 {
		endpoint = fmt.Sprintf("%d / %d replies", d.DestinationReplies, d.Sent)
	}
	if d.DestinationReplies > 0 && d.Received == d.DestinationReplies {
		delay = fmt.Sprintf("%.1f ms", d.AvgMS)
	}
	if a.snapshot.Running || a.hasReport() {
		if a.snapshot.Options.Rounds > 0 {
			samples = fmt.Sprintf("%d / %d", a.snapshot.Rounds, a.snapshot.Options.Rounds)
		} else {
			samples = fmt.Sprintf("%d · continuous", a.snapshot.Rounds)
		}
	}
	endpointLabel, delayLabel, sampleLabel := "DESTINATION ICMP", "DESTINATION AVG RTT", "COMPLETED ROUNDS"
	if a.snapshot.Options.TCPPort > 0 {
		endpointLabel = fmt.Sprintf("DESTINATION TCP/%d", a.snapshot.Options.TCPPort)
		delayLabel = "DESTINATION REPLY TIME"
	}
	for i, s := range []struct{ label, value string }{{endpointLabel, endpoint}, {delayLabel, delay}, {sampleLabel, samples}} {
		x := 44 + i*(cardW+12)
		a.drawString(dc, s.label, x, 251, cardW-32, 20, 4, colorMuted, 0x20)
		a.drawString(dc, s.value, x, 272, cardW-32, 26, 2, colorText, 0x20)
	}
	sectionTitle := "Route"
	description := "ICMP · no reply ≠ forwarding loss"
	if a.snapshot.TargetIP != "" {
		description = a.snapshot.Family + " · " + a.snapshot.TargetIP
	}
	if a.snapshot.Options.TCPPort > 0 {
		description = fmt.Sprintf("TCP/%d · %s · %s", a.snapshot.Options.TCPPort, a.snapshot.Family, a.snapshot.TargetIP)
	}
	a.drawString(dc, sectionTitle, 28, 318, 140, 28, 2, colorText, 0x20)
	a.drawString(dc, description, 105, 322, w-510, 24, 4, colorMuted, 0x20|0x8000)
	analysisTop, analysisHeight := a.analysisBounds()
	a.card(dc, 28, analysisTop, w-56, analysisHeight, colorWhite)
	title := "Analysis · waiting for a trace"
	accent := colorTeal
	if a.analysis.Title != "" {
		title = a.analysis.Title
	}
	if a.analysis.Severity == model.SeverityWarning {
		accent = colorAmber
	}
	if a.analysis.Severity == model.SeverityError {
		accent = colorRed
	}
	a.drawString(dc, title, 44, analysisTop+16, w-270, 30, 2, accent, 0x20|0x8000)
	status := a.status
	if a.snapshot.Demo {
		status = "EXAMPLE DATA · no network traffic sent"
	}
	a.drawString(dc, status, 28, h-42, w-56, 26, 4, colorMuted, 0x20|0x8000)
}
func (a *application) paintButton(d *drawItemStruct) {
	if d == nil {
		return
	}
	id := int(d.CtlID)
	bg, fg, border := colorWhite, colorText, colorBorder
	if id == buttonStart {
		bg, fg, border = colorTeal, colorWhite, colorTeal
	}
	if id == buttonAbout {
		bg, fg, border = colorBackground, colorTeal, colorBackground
	}
	if id == buttonDetails {
		bg, fg, border = colorWhite, colorTeal, colorWhite
	}
	if d.ItemState&4 != 0 {
		bg, fg, border = rgb(236, 241, 244), rgb(151, 163, 171), rgb(231, 237, 241)
	}
	if d.ItemState&1 != 0 && d.ItemState&4 == 0 {
		if id == buttonStart {
			bg = rgb(0, 91, 87)
		} else {
			bg = rgb(227, 237, 241)
		}
	}
	rounded(d.DC, d.Bounds, bg, border, a.scale(8))
	old, _, _ := selectObject.Call(d.DC, a.fonts[0])
	defer selectObject.Call(d.DC, old)
	setTextColor.Call(d.DC, fg)
	setBkMode.Call(d.DC, 1)
	r := d.Bounds
	drawText.Call(d.DC, uintptr(unsafe.Pointer(u16(windowText(d.Window)))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0x25)
	if d.ItemState&0x10 != 0 {
		r.Left += 4
		r.Top += 4
		r.Right -= 4
		r.Bottom -= 4
		drawFocusRect.Call(d.DC, uintptr(unsafe.Pointer(&r)))
	}
}

func windowText(h uintptr) string {
	n, _, _ := getWindowTextLength.Call(h)
	if n > 200000 {
		n = 200000
	}
	buf := make([]uint16, n+1)
	getWindowText.Call(h, uintptr(unsafe.Pointer(&buf[0])), n+1)
	return syscall.UTF16ToString(buf)
}
func (a *application) combo(id int) int {
	v, _, _ := sendMessage.Call(a.controls[id], cbGetCurSel, 0, 0)
	return int(v)
}
func (a *application) integer(id int) (int, error) {
	return strconv.Atoi(strings.TrimSpace(windowText(a.controls[id])))
}
func (a *application) tcpSelected() bool {
	checked, _, _ := sendMessage.Call(a.controls[controlTCP], 0x00F0, 0, 0)
	return checked == 1
}
func (a *application) options() (model.Options, error) {
	o := trace.DefaultOptions(strings.TrimSpace(windowText(a.controls[controlTarget])))
	fi := a.combo(controlFamily)
	if fi < 0 || fi > 2 {
		fi = 0
	}
	o.Family = []string{"auto", "ipv4", "ipv6"}[fi]
	ri := a.combo(controlRounds)
	if ri < 0 || ri > 2 {
		ri = 0
	}
	o.Rounds = []int{100, 300, 0}[ri]
	var err error
	if o.MaxHops, err = a.integer(controlMaxHops); err != nil {
		return o, fmt.Errorf("Max hops must be a number between 1 and 64")
	}
	ms, e := a.integer(controlTimeout)
	if e != nil {
		return o, fmt.Errorf("Timeout must be a number in milliseconds")
	}
	o.Timeout = time.Duration(ms) * time.Millisecond
	ms, e = a.integer(controlInterval)
	if e != nil {
		return o, fmt.Errorf("Interval must be a number in milliseconds")
	}
	o.Interval = time.Duration(ms) * time.Millisecond
	dnsChecked, _, _ := sendMessage.Call(a.controls[controlDNS], 0x00F0, 0, 0)
	o.ResolveDNS = dnsChecked == 1
	if a.tcpSelected() {
		if o.TCPPort, err = a.integer(controlPort); err != nil || o.TCPPort < 1 || o.TCPPort > 65535 {
			return o, fmt.Errorf("TCP port must be between 1 and 65535")
		}
	}
	return o, trace.ValidateOptions(o)
}
func (a *application) command(id int) {
	switch id {
	case controlTCP:
		a.setRunning(a.running)
	case buttonStart:
		a.start()
	case buttonStop:
		if a.cancel != nil {
			a.cancel()
			a.status = "Stopping · waiting for active requests"
			enableWindow.Call(a.controls[buttonStop], 0)
			invalidateRect.Call(a.window, 0, 1)
		}
	case buttonCopy:
		a.copyReport()
	case buttonSave:
		a.saveReport(false)
	case buttonJSON:
		a.saveReport(true)
	case buttonDemo:
		if !a.running {
			a.loadDemo()
		}
	case buttonAbout:
		a.alert("About mtr4win", "mtr4win "+model.Version+"\n\nNative Windows IPv4 / IPv6 diagnostics with local interpretation.\nOriginal application code: MIT license.\n\nNo accounts, analytics, tracking, third-party ads or report uploads. DNS and diagnostic traffic use the network you choose to test. TXT and JSON exports stay on your PC until you share them.\n\nICMP MTR runs as a normal user. For TCP MTR, open the app with Run as administrator: it receives router ICMP replies directly while sending ordinary TCP probes. No capture driver or ICMP echo requests are used in TCP mode. The app does not elevate itself or change firewall rules.\n\nWindows 10 / 11.")
	case buttonDetails:
		if a.snapshot.Options.TCPPort > 0 || !a.hasReport() && a.tcpSelected() {
			a.alert("How to read TCP MTR", "Open the app with Run as administrator for TCP MTR. Each round sends ordinary TCP probes to the selected port at increasing TTL/hop limits. A direct ICMP receiver matches the router replies to those probes. No ICMP echo requests or capture driver are used.\n\nNo reply means no matching response to that TCP probe. A silent or rate-limited intermediate router is not faulty if later hops respond normally. Look for degradation that persists through downstream hops and the independent destination samples.\n\nIf the destination responds but intermediate rows remain *, path visibility is incomplete. Router reply policies and firewall or return-path filtering can still hide hops. See README.md for optional Time Exceeded firewall rules. The app never changes those rules automatically.\n\nOpen means a TCP handshake succeeded. Refused means a reset/rejection was received; it counts as a response, not loss. No application payload is sent.\n\nTCP timers may include retransmissions, and changing source ports may reveal different load-balanced paths. The analysis suggests a segment to investigate only when the observations support it; it cannot guarantee an exact faulty router.")
		} else {
			a.alert("How to read a trace", "No reply = this probe did not receive an ICMP response. It is not proof that the router dropped forwarded traffic.\n\nIf later hops and the destination respond, a silent intermediate hop may simply filter, limit or deprioritize diagnostic replies.\n\nDestination ICMP loss can also be caused by ICMP filtering or rate limiting at the target or on the return path. Use TCP MTR to trace toward a chosen port.\n\nA possible onset segment is suggested only with sufficient samples, comparable coverage, stable responders and loss continuing through downstream hops. It does not identify a guilty router or provider.\n\nHigh RTT at one hop is not link latency. Return routes can differ. IPv4 and IPv6 are separate tests.\n\nJitter is the mean absolute difference between consecutive successful reply RTTs; gaps are skipped. Wait for at least 30 samples, ideally 100 or more. TTL-expired replies have millisecond precision on Windows.")
		}
	}
}
func (a *application) alert(title, text string) {
	messageBox.Call(a.window, uintptr(unsafe.Pointer(u16(text))), uintptr(unsafe.Pointer(u16(title))), 0x40)
}
func (a *application) setRunning(running bool) {
	a.running = running
	enabled := uintptr(1)
	if running {
		enabled = 0
	}
	for _, id := range []int{buttonStart, buttonDemo, controlTarget, controlFamily, controlRounds, controlMaxHops, controlTimeout, controlInterval, controlTCP, controlPort, controlDNS} {
		enableWindow.Call(a.controls[id], enabled)
	}
	if a.tcpSelected() {
		setWindowText.Call(a.controls[buttonStart], uintptr(unsafe.Pointer(u16("Start TCP MTR"))))
	} else {
		enableWindow.Call(a.controls[controlPort], 0)
		setWindowText.Call(a.controls[buttonStart], uintptr(unsafe.Pointer(u16("Start trace"))))
	}
	stop := uintptr(0)
	if running {
		stop = 1
	}
	enableWindow.Call(a.controls[buttonStop], stop)
	hasData := uintptr(0)
	if a.hasReport() {
		hasData = 1
	}
	for _, id := range []int{buttonCopy, buttonSave, buttonJSON} {
		enableWindow.Call(a.controls[id], hasData)
	}
}
func (a *application) start() {
	if a.running {
		return
	}
	o, err := a.options()
	if err != nil {
		a.alert("Check trace settings", err.Error())
		return
	}
	a.runID++
	run := a.runID
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	a.snapshot = model.Snapshot{Options: o, Running: true}
	a.analysis = model.Analysis{}
	a.rows = nil
	sendMessage.Call(a.list, lvmFirst+9, 0, 0)
	a.refreshRows()
	setWindowText.Call(a.details, uintptr(unsafe.Pointer(u16("Resolving the destination with the system resolver…\r\nThe resolved IP stays fixed for this run."))))
	a.status = "Resolving · " + o.Target
	a.setRunning(true)
	invalidateRect.Call(a.window, 0, 1)
	go func() {
		emit := func(s model.Snapshot) {
			event := uiEvent{Run: run, Snapshot: s}
			select {
			case a.updates <- event:
			default:
				select {
				case <-a.updates:
				default:
				}
				a.updates <- event
			}
			postMessage.Call(a.window, wmUpdate, 0, 0)
		}
		_ = trace.Run(ctx, o, emit)
	}()
}
func (a *application) drainUpdates() {
	for {
		select {
		case ev := <-a.updates:
			if ev.Run == a.runID {
				a.snapshot = ev.Snapshot
			}
		default:
			a.refresh()
			return
		}
	}
}
func (a *application) refresh() {
	wasRunning := a.running
	a.analysis = analysis.Analyze(a.snapshot)
	a.rows = trace.VisibleHops(a.snapshot)
	a.refreshRows()
	var text strings.Builder
	if a.snapshot.Demo {
		text.WriteString("EXAMPLE DATA — synthetic observations, no network test.\r\n\r\n")
	}
	text.WriteString(a.analysis.Summary)
	if a.analysis.Provisional {
		text.WriteString("\r\nProvisional: collect more valid samples before drawing conclusions.")
	}
	for _, f := range a.analysis.Findings {
		text.WriteString("\r\n\r\n" + f.Title + "\r\n" + f.Detail)
	}
	if t := a.snapshot.TCPStats; a.snapshot.Options.TCPPort > 0 && t != nil && t.LastError != "" {
		fmt.Fprintf(&text, "\r\n\r\nLatest TCP result: %s\r\n%s", report.TCPStatus(t.LastStatus), t.LastError)
	}
	setWindowText.Call(a.details, uintptr(unsafe.Pointer(u16(text.String()))))
	a.setRunning(a.snapshot.Running)
	if a.snapshot.Error != "" {
		a.status = a.snapshot.Error
	} else if a.snapshot.Running {
		if a.snapshot.Options.TCPPort > 0 {
			a.status = fmt.Sprintf("Running · %d complete rounds · TCP/%d", a.snapshot.Rounds, a.snapshot.Options.TCPPort)
		} else {
			a.status = fmt.Sprintf("Running · %d complete rounds · ICMP", a.snapshot.Rounds)
		}
	} else {
		a.status = fmt.Sprintf("Stopped · %d complete rounds · reports stay on this PC", a.snapshot.Rounds)
	}
	invalidateRect.Call(a.window, 0, 0)
	if wasRunning && !a.snapshot.Running && a.snapshot.Options.TCPPort > 0 && a.snapshot.Error != "" && a.snapshot.Destination.Sent == 0 {
		a.alert("TCP MTR could not start", a.snapshot.Error)
	}
}
func (a *application) refreshRows() {
	sendMessage.Call(a.list, 0x000B, 0, 0)
	defer func() { sendMessage.Call(a.list, 0x000B, 1, 0); invalidateRect.Call(a.list, 0, 0) }()
	tcp := a.snapshot.Options.TCPPort > 0
	if tcp != a.tableTCP {
		a.tableTCP = tcp
		for i, name := range tableColumns(tcp) {
			col := lvColumn{Mask: 4, Text: u16(name)}
			sendMessage.Call(a.list, lvmFirst+96, uintptr(i), uintptr(unsafe.Pointer(&col)))
		}
	}
	count, _, _ := sendMessage.Call(a.list, lvmFirst+4, 0, 0)
	for int(count) > len(a.rows) {
		count--
		sendMessage.Call(a.list, lvmFirst+8, count, 0)
	}
	for i, h := range a.rows {
		a.setTableRow(i, count, hopTableRow(a.snapshot, a.analysis, h))
	}
}
func (a *application) setTableRow(index int, count uintptr, values []string) {
	if index >= int(count) {
		item := lvItem{Mask: 1, Item: int32(index), Text: u16(values[0])}
		sendMessage.Call(a.list, lvmFirst+77, 0, uintptr(unsafe.Pointer(&item)))
	}
	for j, value := range values {
		item := lvItem{SubItem: int32(j), Text: u16(value)}
		sendMessage.Call(a.list, lvmFirst+116, uintptr(index), uintptr(unsafe.Pointer(&item)))
	}
}
func (a *application) loadDemo() {
	if a.running {
		return
	}
	a.runID++
	scenarios := []string{"healthy", "persistent_loss", "unreachable"}
	if a.tcpSelected() {
		scenarios = []string{"tcp_healthy", "tcp_persistent_loss", "tcp_refused", "tcp_timeout"}
	}
	a.snapshot = trace.DemoSnapshot(scenarios[a.demoIndex%len(scenarios)])
	if a.snapshot.Options.TCPPort > 0 {
		setWindowText.Call(a.controls[controlPort], uintptr(unsafe.Pointer(u16(strconv.Itoa(a.snapshot.Options.TCPPort)))))
	}
	dnsChecked, _, _ := sendMessage.Call(a.controls[controlDNS], 0x00F0, 0, 0)
	a.snapshot.Options.ResolveDNS = dnsChecked == 1
	if !a.snapshot.Options.ResolveDNS {
		a.snapshot.Hostnames = nil
	}
	a.demoIndex++
	a.snapshot.Demo = true
	setWindowText.Call(a.controls[controlTarget], uintptr(unsafe.Pointer(u16(a.snapshot.Options.Target))))
	a.refresh()
}
func (a *application) hasReport() bool {
	return a.snapshot.Version != "" && !a.snapshot.UpdatedAt.IsZero()
}
func (a *application) copyReport() {
	if !a.hasReport() {
		return
	}
	data, err := syscall.UTF16FromString(report.Text(a.snapshot, a.analysis))
	if err != nil {
		a.alert("Copy failed", err.Error())
		return
	}
	if ok, _, _ := user32.NewProc("OpenClipboard").Call(a.window); ok == 0 {
		a.alert("Copy failed", "The clipboard is in use. Try again.")
		return
	}
	defer user32.NewProc("CloseClipboard").Call()
	h, _, _ := kernel32.NewProc("GlobalAlloc").Call(0x0002, uintptr(len(data)*2))
	if h == 0 {
		a.alert("Copy failed", "Cannot allocate clipboard memory.")
		return
	}
	p, _, _ := kernel32.NewProc("GlobalLock").Call(h)
	if p == 0 {
		kernel32.NewProc("GlobalFree").Call(h)
		return
	}
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(p)), len(data)), data)
	kernel32.NewProc("GlobalUnlock").Call(h)
	user32.NewProc("EmptyClipboard").Call()
	if ok, _, _ := user32.NewProc("SetClipboardData").Call(13, h); ok == 0 {
		kernel32.NewProc("GlobalFree").Call(h)
		a.alert("Copy failed", "Windows could not set the clipboard.")
		return
	}
	a.status = "Report copied · ready to paste into a support ticket"
	invalidateRect.Call(a.window, 0, 0)
}
func (a *application) saveReport(asJSON bool) {
	if !a.hasReport() {
		return
	}
	ext := "txt"
	kind := "Text report (*.txt)\x00*.txt\x00All files\x00*.*\x00\x00"
	data := []byte(report.Text(a.snapshot, a.analysis))
	if asJSON {
		ext = "json"
		kind = "JSON report (*.json)\x00*.json\x00All files\x00*.*\x00\x00"
		var err error
		data, err = report.JSON(a.snapshot, a.analysis)
		if err != nil {
			a.alert("Save failed", err.Error())
			return
		}
	}
	// Embedded NUL separators are required by OPENFILENAME's filter API.
	filter := make([]uint16, 0, len(kind))
	for _, r := range kind {
		filter = append(filter, uint16(r))
	}
	name := make([]uint16, 32768)
	copy(name, syscall.StringToUTF16("mtr4win-"+time.Now().Format("20060102-150405")+"."+ext))
	ofn := openFileName{Owner: a.window, Filter: &filter[0], FilterIndex: 1, File: &name[0], MaxFile: uint32(len(name)), Title: u16("Save diagnostic report"), Flags: 0x00000002 | 0x00000800 | 0x00080000 | 0x00000008, DefaultExtension: u16(ext)}
	ofn.Size = uint32(unsafe.Sizeof(ofn))
	if ok, _, _ := comdlg32.NewProc("GetSaveFileNameW").Call(uintptr(unsafe.Pointer(&ofn))); ok == 0 {
		return
	}
	if err := os.WriteFile(syscall.UTF16ToString(name), data, 0600); err != nil {
		a.alert("Save failed", err.Error())
		return
	}
	a.status = "Report saved · " + syscall.UTF16ToString(name)
	invalidateRect.Call(a.window, 0, 0)
}
