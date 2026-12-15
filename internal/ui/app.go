package ui

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"photovault/internal/media"
)

func Run(storage Storage) error {
	if err := media.CleanupStaleTempDirectories(); err != nil {
		return err
	}
	application := app.NewWithID("com.library.viewer")
	application.Settings().SetTheme(theme.DarkTheme())
	window := application.NewWindow("Библиотека")
	window.Resize(fyne.NewSize(1040, 720))

	library := NewLibrary(window, storage, media.Viewer{})
	library.SetPreferences(application.Preferences())
	tabs := container.NewAppTabs(
		container.NewTabItem("Библиотека", library.Build()),
		container.NewTabItem("Метки", library.BuildTags()),
		container.NewTabItem("Создать", container.NewPadded(newCreateForm(window, storage, library))),
		container.NewTabItem("Восстановить", container.NewPadded(newRestoreForm(window, storage, library))),
		container.NewTabItem("Безопасность", container.NewPadded(newSecurityForm(window, storage, library))),
	)

	accessCode := strings.TrimSpace(accessCodeFromEnvironment())
	status := widget.NewLabel("")
	input := widget.NewPasswordEntry()
	input.SetPlaceHolder("Код доступа")
	var deadline *time.Timer
	unlock := func() {
		if accessCode == "" {
			status.SetText("Код доступа не настроен для этого приложения")
			return
		}
		if !strings.EqualFold(input.Text, accessCode) {
			input.SetText("")
			status.SetText("Неверный код доступа")
			return
		}
		if deadline != nil {
			deadline.Stop()
		}
		input.SetText("")
		window.SetContent(tabs)
	}
	openButton := widget.NewButton("Открыть", unlock)
	if accessCode == "" {
		input.Disable()
		openButton.Disable()
		status.SetText("Код доступа не настроен для этого приложения")
	}
	input.OnSubmitted = func(string) { unlock() }
	window.SetContent(container.NewCenter(container.NewVBox(
		widget.NewLabelWithStyle("Хранилище", fyne.TextAlignCenter, fyne.TextStyle{Bold: true}),
		input,
		openButton,
		status,
	)))
	deadline = time.AfterFunc(20*time.Second, func() {
		fyne.Do(func() { window.Close() })
	})
	window.ShowAndRun()
	if deadline != nil {
		deadline.Stop()
	}
	library.Close()
	return nil
}

func accessCodeFromEnvironment() string {
	if value := strings.TrimSpace(os.Getenv("LIBRARY_ACCESS_CODE")); value != "" {
		return value
	}
	if runtime.GOOS == "darwin" {
		if output, err := exec.Command("/bin/launchctl", "getenv", "LIBRARY_ACCESS_CODE").Output(); err == nil {
			return strings.TrimSpace(string(output))
		}
	}
	return ""
}
