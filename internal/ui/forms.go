package ui

import (
	"fmt"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"photovault/internal/vault"
)

func newCreateForm(window fyne.Window, storage CreateStorage, library *Library) fyne.CanvasObject {
	source, destination := "", ""
	key := widget.NewPasswordEntry()
	key.SetPlaceHolder("Ключ доступа")
	clearSource := widget.NewCheck("Удалить исходные файлы после добавления", nil)
	status := widget.NewLabel("")

	var create *widget.Button
	create = widget.NewButtonWithIcon("Создать", theme.DocumentSaveIcon(), func() {
		if source == "" || destination == "" {
			status.SetText("Сначала выберите обе папки")
			return
		}
		options := vault.CreateOptions{Source: source, Destination: destination, Key: key.Text, ClearSource: clearSource.Checked}
		collectionPath, err := vault.CollectionFilePath(destination)
		if err != nil {
			status.SetText("Не удалось определить путь хранилища: " + err.Error())
			return
		}
		release := library.beginCriticalOperationFor(collectionPath)
		status.SetText("Выполняется…")
		create.Disable()
		go func() {
			result, err := storage.Create(options)
			release()
			fyne.Do(func() {
				create.Enable()
				if err != nil {
					status.SetText("Не удалось создать хранилище: " + err.Error())
					library.refreshIfActive(result.CollectionPath)
					return
				}
				status.SetText(createSummary(result, options.ClearSource))
				library.refreshIfActive(result.CollectionPath)
			})
		}()
	})
	return container.NewVBox(
		widget.NewLabelWithStyle("Создать хранилище", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		folderField(window, "Папка с исходными файлами", &source, status),
		folderField(window, "Сохранить в", &destination, status),
		widget.NewLabel("Ключ доступа"), key, clearSource,
		create, status,
	)
}

func newRestoreForm(window fyne.Window, storage RestoreStorage, library *Library) fyne.CanvasObject {
	collection, destination := "", ""
	key := widget.NewPasswordEntry()
	key.SetPlaceHolder("Ключ доступа")
	status := widget.NewLabel("")
	status.Wrapping = fyne.TextWrapWord
	collectionLabel := widget.NewLabel("Не выбрано")
	destinationLabel := widget.NewLabel("Не выбрано")
	var busy bool
	var operationID uint64
	var restoreButton *widget.Button
	controls := make([]*widget.Button, 0, 3)
	setBusy := func(value bool) {
		busy = value
		for _, control := range controls {
			if value {
				control.Disable()
			} else {
				control.Enable()
			}
		}
		if value {
			key.Disable()
		} else {
			key.Enable()
		}
	}
	chooseCollection := widget.NewButton("Выбрать файл", func() {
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
			collectionLabel.SetText(reader.URI().Name())
		}, window)
	})
	chooseDestination := widget.NewButton("Выбрать папку", func() {
		if busy {
			return
		}
		dialog.ShowFolderOpen(func(uri fyne.ListableURI, err error) {
			if err != nil {
				status.SetText("Не удалось выбрать папку: " + err.Error())
				return
			}
			if uri == nil {
				return
			}
			destination = uri.Path()
			destinationLabel.SetText(uri.Name())
		}, window)
	})
	restoreButton = widget.NewButtonWithIcon("Восстановить", theme.FolderOpenIcon(), func() {
		if busy {
			return
		}
		if collection == "" || destination == "" {
			status.SetText("Сначала выберите файл и папку назначения")
			return
		}
		collectionPath, destinationPath, password := collection, destination, key.Text
		dialog.ShowConfirm("Восстановить файлы", "Файлы с такими именами в папке назначения будут заменены.", func(confirmed bool) {
			if !confirmed || busy {
				return
			}
			operationID++
			thisOperation := operationID
			setBusy(true)
			status.SetText("Восстанавливаю файлы…")
			release := library.trackOperation()
			go func() {
				err := storage.Restore(vault.RestoreOptions{Collection: collectionPath, Destination: destinationPath, Key: password})
				release()
				fyne.Do(func() {
					if thisOperation != operationID {
						return
					}
					setBusy(false)
					if err != nil {
						status.SetText("Не удалось восстановить файлы: " + err.Error())
						return
					}
					status.SetText("Файлы восстановлены")
				})
			}()
		}, window)
	})
	controls = append(controls, chooseCollection, chooseDestination, restoreButton)
	return container.NewVBox(
		widget.NewLabelWithStyle("Восстановить хранилище", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		widget.NewLabel("Файл хранилища"), container.NewHBox(chooseCollection, collectionLabel),
		widget.NewLabel("Папка назначения"), container.NewHBox(chooseDestination, destinationLabel),
		widget.NewLabel("Ключ доступа"), key,
		restoreButton, status,
	)
}

func folderField(window fyne.Window, title string, selected *string, status *widget.Label) fyne.CanvasObject {
	value := widget.NewLabel("Не выбрано")
	pick := widget.NewButton("Выбрать папку", func() {
		dialog.ShowFolderOpen(func(uri fyne.ListableURI, err error) {
			if err != nil {
				status.SetText("Не удалось выбрать папку: " + err.Error())
				return
			}
			if uri == nil {
				return
			}
			*selected = uri.Path()
			value.SetText(uri.Name())
		}, window)
	})
	return container.NewVBox(widget.NewLabel(title), container.NewHBox(pick, value))
}

func createSummary(result vault.CreateResult, cleared bool) string {
	message := "Хранилище успешно создано"
	if result.DuplicateFiles > 0 {
		message += fmt.Sprintf(". Пропущено дубликатов: %d", result.DuplicateFiles)
	}
	if result.SkippedSymlinks > 0 {
		message += fmt.Sprintf(". Пропущено символических ссылок: %d", result.SkippedSymlinks)
	}
	if result.SkippedHiddenFiles > 0 {
		message += fmt.Sprintf(". Пропущено скрытых файлов: %d", result.SkippedHiddenFiles)
	}
	if cleared {
		message += fmt.Sprintf(". Удалено исходных файлов: %d", result.ClearedFiles)
	}
	return message
}
