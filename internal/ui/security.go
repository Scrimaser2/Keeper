package ui

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func newSecurityForm(window fyne.Window, storage SecurityStorage, library *Library) fyne.CanvasObject {
	collection := ""
	pathLabel := widget.NewLabel("Не выбрано")
	currentPassword := widget.NewPasswordEntry()
	currentPassword.SetPlaceHolder("Текущий ключ доступа")
	newPassword := widget.NewPasswordEntry()
	newPassword.SetPlaceHolder("Новый ключ доступа")
	confirmPassword := widget.NewPasswordEntry()
	confirmPassword.SetPlaceHolder("Повторите новый ключ")
	status := widget.NewLabel("")
	status.Wrapping = fyne.TextWrapWord
	var busy bool
	var operationID uint64
	operationButtons := make([]*widget.Button, 0, 4)
	passwordFields := []*widget.Entry{currentPassword, newPassword, confirmPassword}
	setBusy := func(value bool) {
		busy = value
		for _, button := range operationButtons {
			if value {
				button.Disable()
			} else {
				button.Enable()
			}
		}
		for _, field := range passwordFields {
			if value {
				field.Disable()
			} else {
				field.Enable()
			}
		}
	}

	choose := widget.NewButtonWithIcon("Выбрать хранилище", theme.FolderOpenIcon(), func() {
		if busy {
			return
		}
		dialog.ShowFileOpen(func(reader fyne.URIReadCloser, err error) {
			if err != nil {
				status.SetText("Не удалось выбрать файл: " + err.Error())
				return
			}
			if reader == nil {
				return
			}
			defer reader.Close()
			collection = reader.URI().Path()
			pathLabel.SetText(reader.URI().Name())
		}, window)
	})

	run := func(message string, operation func(string) error, onSuccess func(string)) {
		if busy {
			return
		}
		if collection == "" {
			status.SetText("Сначала выберите хранилище")
			return
		}
		path := collection
		operationID++
		thisOperation := operationID
		setBusy(true)
		status.SetText(message)
		release := library.beginCriticalOperationFor(path)
		go func() {
			err := operation(path)
			release()
			fyne.Do(func() {
				if thisOperation != operationID {
					return
				}
				setBusy(false)
				if err != nil {
					status.SetText("Операция не выполнена: " + err.Error())
					return
				}
				if onSuccess != nil {
					onSuccess(path)
				}
				status.SetText("Операция успешно завершена")
			})
		}()
	}

	changePassword := widget.NewButton("Сменить пароль", func() {
		if newPassword.Text == "" || newPassword.Text != confirmPassword.Text {
			status.SetText("Введите новый пароль одинаково в обоих полях")
			return
		}
		password, replacement := currentPassword.Text, newPassword.Text
		run("Обновляю оболочку ключа…", func(path string) error {
			return storage.ChangePassword(path, password, replacement)
		}, func(path string) {
			currentPassword.SetText(replacement)
			newPassword.SetText("")
			confirmPassword.SetText("")
			library.refreshAfterSecurityChange(path, replacement)
		})
	})
	rotateKey := widget.NewButtonWithIcon("Выполнить полную ротацию DEK", theme.ViewRefreshIcon(), func() {
		password := currentPassword.Text
		dialog.ShowConfirm("Полная ротация ключа данных", "Все активные файлы будут расшифрованы и зашифрованы заново. Операция может занять много времени.", func(confirmed bool) {
			if confirmed {
				run("Перешифровываю данные новым DEK…", func(path string) error { return storage.RotateDataKey(path, password) }, func(path string) {
					library.refreshAfterSecurityChange(path, password)
				})
			}
		}, window)
	})
	verify := widget.NewButton("Проверить целостность файлов", func() {
		password := currentPassword.Text
		run("Проверяю все активные файлы…", func(path string) error { return storage.Verify(path, password) }, nil)
	})
	operationButtons = append(operationButtons, choose, changePassword, rotateKey, verify)
	status.TextStyle = fyne.TextStyle{Italic: true}
	return container.NewVBox(
		widget.NewLabelWithStyle("Безопасность и обслуживание", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		container.NewHBox(choose, pathLabel),
		widget.NewLabel("Текущий пароль"), currentPassword,
		widget.NewSeparator(),
		widget.NewLabel("Смена пароля перепаковывает DEK, не перешифровывая файлы."),
		widget.NewLabel("Полная ротация создаёт новый DEK и перешифровывает активные файлы."),
		newPassword, confirmPassword,
		changePassword, rotateKey,
		widget.NewSeparator(), verify,
		status,
	)
}
