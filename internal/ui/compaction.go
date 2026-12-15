package ui

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
	"photovault/internal/vault"
)

type libraryCompactionEvent struct {
	status    vault.AutomaticCompactionStatus
	automatic bool
}

func (l *Library) startCompactionStatusWorker() {
	if l.statusEvents != nil {
		return
	}
	l.statusEvents = make(chan libraryCompactionEvent, 1)
	l.statusStop = make(chan struct{})
	l.statusDone = make(chan struct{})
	go func() {
		defer close(l.statusDone)
		for {
			select {
			case <-l.statusStop:
				return
			case event := <-l.statusEvents:
				applied := make(chan struct{})
				fyne.Do(func() {
					select {
					case <-l.statusStop:
						close(applied)
						return
					default:
					}
					l.applyCompactionStatus(event)
					close(applied)
				})
				select {
				case <-applied:
				case <-l.statusStop:
					return
				}
			}
		}
	}()
}

func (l *Library) queueCompactionStatus(status vault.AutomaticCompactionStatus) {
	l.queueCompactionEvent(libraryCompactionEvent{status: status, automatic: true})
}

func (l *Library) queueCompactionEvent(event libraryCompactionEvent) {
	if l.statusEvents == nil || l.statusStop == nil {
		return
	}
	select {
	case <-l.statusStop:
		return
	default:
	}
	select {
	case l.statusEvents <- event:
	default:
		select {
		case <-l.statusEvents:
		default:
		}
		select {
		case l.statusEvents <- event:
		default:
		}
	}
}

func (l *Library) applyCompactionStatus(event libraryCompactionEvent) {
	status := event.status
	if status.ContainerPath != "" && filepath.Clean(status.ContainerPath) != filepath.Clean(l.collection) {
		return
	}
	if status.Usage != nil && l.storageUsage != nil {
		l.storageUsage.SetText(formatStorageUsage(*status.Usage))
	}
	if status.Progress.Stage != "" && l.compactionProgress != nil {
		l.compactionProgress.Show()
		l.compactionProgressLabel(status.Progress)
		l.cancelButton.Enable()
		if !status.Progress.Cancellable {
			l.cancelButton.Disable()
		}
		if status.Progress.TotalBytes > 0 {
			fraction := float64(status.Progress.ProcessedBytes) / float64(status.Progress.TotalBytes)
			l.compactionProgress.SetValue(math.Max(0, math.Min(1, fraction)))
		}
	}
	if l.compactionStatus != nil {
		l.compactionStatus.SetText(compactionStatusText(status))
	}
	if status.State == vault.AutomaticCompactionComplete || status.State == vault.AutomaticCompactionFailed {
		if l.lastOperationStatus != nil {
			l.lastOperationStatus.SetText("Последняя операция: " + compactionStatusText(status))
		}
		if l.session != nil {
			saveLastCompactionResult(l.preferences, l.session.Path(), compactionStatusText(status))
		}
	}
	switch status.State {
	case vault.AutomaticCompactionRunning:
		l.compactionActive = true
		l.compactButton.Disable()
	case vault.AutomaticCompactionComplete:
		l.compactionActive = false
		l.compactButton.Enable()
		l.cancelButton.Disable()
		l.compactionProgress.Hide()
		if l.session != nil && filepath.Clean(l.session.Path()) == filepath.Clean(status.ContainerPath) {
			if event.automatic {
				if err := l.reloadSession(); err != nil {
					l.compactionStatus.SetText("Уплотнение выполнено, но список не удалось обновить: " + err.Error())
				}
			} else {
				l.finishManualCompaction()
			}
		}
	case vault.AutomaticCompactionFailed:
		l.compactionActive = false
		l.compactButton.Enable()
		l.cancelButton.Disable()
		l.compactionProgress.Hide()
		if !event.automatic {
			l.finishManualCompaction()
		}
	case vault.AutomaticCompactionCriticalOperation:
		if !event.automatic || l.manualCancel == nil {
			l.compactionActive = false
		}
		l.compactButton.Enable()
		l.cancelButton.Disable()
		l.compactionProgress.Hide()
	default:
		if event.automatic && status.State != vault.AutomaticCompactionRetrying {
			l.compactionActive = false
			l.compactButton.Enable()
			l.cancelButton.Disable()
			l.compactionProgress.Hide()
		}
	}
	l.updateCompactionControls()
}

func (l *Library) compactionProgressLabel(progress vault.CompactionProgress) {
	stage := map[string]string{
		vault.CompactionStagePreparing:  "Подготовка",
		vault.CompactionStageCopying:    "Перенос зашифрованных блоков",
		vault.CompactionStageVerifying:  "Проверка содержимого",
		vault.CompactionStagePublishing: "Публикация контейнера",
		vault.CompactionStageCompleted:  "Готово",
	}[progress.Stage]
	if progress.Stage == vault.CompactionStagePublishing {
		l.progressLabel.SetText(stage)
		return
	}
	if progress.TotalBytes > 0 {
		l.progressLabel.SetText(fmt.Sprintf("%s · %s из %s", stage, formatBytes(progress.ProcessedBytes), formatBytes(progress.TotalBytes)))
	} else {
		l.progressLabel.SetText(stage)
	}
}

func labeledEntry(label string, entry *widget.Entry) fyne.CanvasObject {
	return container.NewVBox(widget.NewLabel(label), entry)
}

func (l *Library) updateCompactionControls() {
	if l.storageUsage == nil {
		return
	}
	active := l.session != nil
	operationBusy := l.compactionActive || l.deleteInProgress
	if l.chooseButton != nil {
		if operationBusy {
			l.chooseButton.Disable()
		} else {
			l.chooseButton.Enable()
		}
	}
	if l.openButton != nil {
		if operationBusy {
			l.openButton.Disable()
		} else {
			l.openButton.Enable()
		}
	}
	if l.compactButton != nil {
		if active && !operationBusy {
			l.compactButton.Enable()
		} else {
			l.compactButton.Disable()
		}
	}
	if l.autoEnabled != nil {
		l.autoEnabled.Disable()
		l.suppressPrefs = true
		l.autoEnabled.SetChecked(l.compactionPrefs.Enabled)
		l.suppressPrefs = false
		if active && !l.deleteInProgress {
			l.autoEnabled.Enable()
		}
	}
	if l.settingsButton != nil {
		if active && !l.deleteInProgress {
			l.settingsButton.Enable()
		} else {
			l.settingsButton.Disable()
		}
	}
	if !active {
		l.storageUsage.SetText("Откройте хранилище, чтобы увидеть занятое и освобождаемое место")
	}
}

func (l *Library) toggleAutomaticCompaction(enabled bool) {
	if l.suppressPrefs || l.session == nil {
		return
	}
	l.compactionPrefs.Enabled = enabled
	saveAutomaticCompactionSettings(l.preferences, l.session.Path(), l.compactionPrefs)
	if l.autoCompactor != nil {
		l.autoCompactor.SetSettings(l.compactionPrefs)
	}
}

func (l *Library) openCompactionSettings() {
	if l.session == nil {
		return
	}
	settings := l.compactionPrefs
	minimum := widget.NewEntry()
	minimum.SetText(strconv.FormatInt(settings.MinimumReclaimableBytes>>20, 10))
	normal := widget.NewEntry()
	normal.SetText(strconv.Itoa(int(settings.FragmentationThreshold * 100)))
	priority := widget.NewEntry()
	priority.SetText(strconv.Itoa(int(settings.PriorityFragmentationThreshold * 100)))
	idle := widget.NewEntry()
	idle.SetText(strconv.Itoa(int(settings.IdleDelay.Seconds())))
	cooldown := widget.NewEntry()
	cooldown.SetText(strconv.Itoa(int(settings.Cooldown.Minutes())))
	ioLimit := widget.NewEntry()
	ioLimit.SetText(strconv.FormatInt(settings.IOBytesPerSecond>>20, 10))
	form := container.NewVBox(
		labeledEntry("Минимум освобождаемого места · МиБ", minimum),
		labeledEntry("Обычный порог фрагментации · %", normal),
		labeledEntry("Приоритетный порог · %", priority),
		labeledEntry("Простой перед запуском · секунды", idle),
		labeledEntry("Интервал между запусками · минуты", cooldown),
		labeledEntry("Лимит фонового чтения · МиБ/с · 0 без лимита", ioLimit),
	)
	view := dialog.NewCustom("Уплотнение хранилища", "Закрыть", container.NewVBox(form), l.window)
	view.Resize(fyne.NewSize(480, 440))
	form.Add(container.NewHBox(
		widget.NewButton("По умолчанию", func() {
			settings = vault.DefaultAutomaticCompactionSettings()
			minimum.SetText(strconv.FormatInt(settings.MinimumReclaimableBytes>>20, 10))
			normal.SetText(strconv.Itoa(int(settings.FragmentationThreshold * 100)))
			priority.SetText(strconv.Itoa(int(settings.PriorityFragmentationThreshold * 100)))
			idle.SetText(strconv.Itoa(int(settings.IdleDelay.Seconds())))
			cooldown.SetText(strconv.Itoa(int(settings.Cooldown.Minutes())))
			ioLimit.SetText(strconv.FormatInt(settings.IOBytesPerSecond>>20, 10))
		}),
		widget.NewButton("Сохранить", func() {
			if err := readCompactionSettings(minimum, normal, priority, idle, cooldown, ioLimit, &settings); err != nil {
				dialog.ShowError(err, l.window)
				return
			}
			l.compactionPrefs = settings
			saveAutomaticCompactionSettings(l.preferences, l.session.Path(), settings)
			if l.autoCompactor != nil {
				l.autoCompactor.SetSettings(settings)
			}
			l.updateCompactionControls()
			view.Hide()
		}),
	))
	view.Show()
}

func readCompactionSettings(minimum, normal, priority, idle, cooldown, ioLimit *widget.Entry, settings *vault.AutomaticCompactionSettings) error {
	minimumMiB, err := strconv.ParseInt(strings.TrimSpace(minimum.Text), 10, 64)
	if err != nil || minimumMiB < 0 || minimumMiB > 1<<40 {
		return errors.New("минимальный объём должен быть целым числом от 0 до 1 099 511 627 776 МиБ")
	}
	normalPercent, err := strconv.ParseFloat(strings.TrimSpace(normal.Text), 64)
	if err != nil || normalPercent < 0 || normalPercent > 100 {
		return errors.New("обычный порог должен быть от 0 до 100 процентов")
	}
	priorityPercent, err := strconv.ParseFloat(strings.TrimSpace(priority.Text), 64)
	if err != nil || priorityPercent < normalPercent || priorityPercent > 100 {
		return errors.New("приоритетный порог должен быть не ниже обычного и не выше 100 процентов")
	}
	idleSeconds, err := strconv.ParseInt(strings.TrimSpace(idle.Text), 10, 64)
	if err != nil || idleSeconds < 0 || idleSeconds > 86400 {
		return errors.New("период простоя должен быть от 0 до 86 400 секунд")
	}
	cooldownMinutes, err := strconv.ParseInt(strings.TrimSpace(cooldown.Text), 10, 64)
	if err != nil || cooldownMinutes < 0 || cooldownMinutes > 10080 {
		return errors.New("интервал должен быть от 0 до 10 080 минут")
	}
	ioMiB, err := strconv.ParseInt(strings.TrimSpace(ioLimit.Text), 10, 64)
	if err != nil || ioMiB < 0 || ioMiB > 1<<20 {
		return errors.New("лимит фонового чтения должен быть от 0 до 1 048 576 МиБ/с")
	}
	settings.MinimumReclaimableBytes = minimumMiB << 20
	settings.FragmentationThreshold = normalPercent / 100
	settings.PriorityFragmentationThreshold = priorityPercent / 100
	settings.IdleDelay = time.Duration(idleSeconds) * time.Second
	settings.Cooldown = time.Duration(cooldownMinutes) * time.Minute
	settings.IOBytesPerSecond = ioMiB << 20
	return nil
}

func (l *Library) compactNow() {
	if l.session == nil || l.compactionActive {
		return
	}
	session := l.session
	path, password := session.Path(), l.keyValue
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	l.manualCancel = cancel
	l.manualDone = done
	l.compactionActive = true
	l.compactButton.Disable()
	l.compactionStatus.SetText("Подготавливаю уплотнение…")
	l.compactionProgress.Show()
	l.compactionProgress.SetValue(0)
	release := l.beginCriticalOperation()
	l.manualRelease = release
	l.cancelButton.Enable()
	l.updateCompactionControls()
	go func() {
		before, beforeErr := l.storage.StorageUsage(path, password)
		err := l.storage.CompactWithOptions(path, password, vault.CompactionOptions{
			Context: ctx,
			TryLock: true,
			Progress: func(progress vault.CompactionProgress) {
				l.queueCompactionEvent(libraryCompactionEvent{status: vault.AutomaticCompactionStatus{
					ContainerPath: session.Path(), State: vault.AutomaticCompactionRunning,
					Reason: vault.AutomaticCompactionRunning, Progress: progress,
				}})
			},
		})
		cancel()
		status := vault.AutomaticCompactionStatus{ContainerPath: session.Path(), State: vault.AutomaticCompactionComplete, Reason: vault.AutomaticCompactionComplete}
		if err != nil {
			status.State = vault.AutomaticCompactionFailed
			status.Err = err
		}
		if usage, usageErr := l.storage.StorageUsage(path, password); usageErr == nil {
			status.Usage = &usage
			if beforeErr == nil {
				status.FreedBytes, status.FreedBytesAllocated = vault.ReclaimedStorageBytes(before, usage)
			}
		} else {
			status.State = vault.AutomaticCompactionFailed
			status.Err = fmt.Errorf("после операции не удалось обновить статистику: %w", usageErr)
		}
		l.queueCompactionEvent(libraryCompactionEvent{status: status})
		close(done)
	}()
}

func (l *Library) finishManualCompaction() {
	if l.manualCancel != nil {
		l.manualCancel()
		l.manualCancel = nil
	}
	l.manualDone = nil
	if l.session != nil {
		if err := l.reloadSession(); err != nil && l.compactionStatus != nil {
			l.compactionStatus.SetText("Не удалось обновить список: " + err.Error())
		}
	}
	if l.manualRelease != nil {
		l.manualRelease()
		l.manualRelease = nil
	}
}

func (l *Library) cancelCompaction() {
	if l.manualCancel != nil {
		l.manualCancel()
		return
	}
	if l.autoCompactor != nil {
		l.autoCompactor.CancelCurrent()
	}
}

func (l *Library) beginCriticalOperation() func() {
	l.operationWG.Add(1)
	if l.autoCompactor != nil {
		releaseAutomatic := l.autoCompactor.BeginCriticalOperation()
		var once sync.Once
		return func() {
			once.Do(func() {
				releaseAutomatic()
				l.operationWG.Done()
			})
		}
	}
	var once sync.Once
	return func() { once.Do(l.operationWG.Done) }
}

func (l *Library) beginCriticalOperationFor(path string) func() {
	if l.session != nil && filepath.Clean(l.session.Path()) == filepath.Clean(path) {
		return l.beginCriticalOperation()
	}
	return l.trackOperation()
}

func (l *Library) trackOperation() func() {
	l.operationWG.Add(1)
	var once sync.Once
	return func() { once.Do(l.operationWG.Done) }
}

func (l *Library) refreshIfActive(path string) {
	if l.session != nil && filepath.Clean(l.session.Path()) == filepath.Clean(path) {
		if err := l.reloadSession(); err != nil {
			l.compactionStatus.SetText("Не удалось обновить хранилище: " + err.Error())
		}
	}
}

func compactionStatusText(status vault.AutomaticCompactionStatus) string {
	if status.Err != nil {
		if errors.Is(status.Err, context.Canceled) {
			return "Уплотнение отменено; исходный контейнер сохранён"
		}
		if errors.Is(status.Err, vault.ErrInsufficientSpace) {
			return "Недостаточно свободного места для временной копии контейнера: " + status.Err.Error()
		}
		if errors.Is(status.Err, vault.ErrCollectionBusy) {
			return "Хранилище занято другой операцией; повторите позже"
		}
		return "Уплотнение не выполнено: " + status.Err.Error()
	}
	switch status.State {
	case vault.AutomaticCompactionDisabled:
		return "Автоматическое уплотнение отключено"
	case vault.AutomaticCompactionNoSession:
		return "Откройте хранилище"
	case vault.AutomaticCompactionCriticalOperation:
		return "Ожидает завершения операции записи или обслуживания"
	case vault.AutomaticCompactionDamaged:
		return "Статистику нельзя подтвердить; уплотнение не запущено"
	case vault.AutomaticCompactionNoReclaimable:
		return "Освобождаемого пространства нет"
	case vault.AutomaticCompactionBelowMinimum:
		return "Освобождаемого пространства пока меньше заданного порога"
	case vault.AutomaticCompactionBelowFragmentation:
		return "Фрагментация ниже заданного порога"
	case vault.AutomaticCompactionInsufficientSpace:
		return fmt.Sprintf("Недостаточно места: нужно %s, доступно %s", formatBytes(status.RequiredBytes), formatBytes(status.AvailableBytes))
	case vault.AutomaticCompactionCooldown:
		return "Ожидает минимального интервала между уплотнениями"
	case vault.AutomaticCompactionIdleDelay:
		return "Ожидает периода простоя"
	case vault.AutomaticCompactionReady:
		return "Условия уплотнения выполнены; ожидаю простой"
	case vault.AutomaticCompactionPriority:
		return "Высокая фрагментация; уплотнение начнётся после простоя"
	case vault.AutomaticCompactionRetrying:
		return "Хранилище занято; повторяю ограниченное число раз с паузой"
	case vault.AutomaticCompactionRunning:
		return "Уплотняю хранилище…"
	case vault.AutomaticCompactionComplete:
		if status.FreedBytesAllocated {
			return fmt.Sprintf("Уплотнение завершено · выделенное место уменьшилось на %s", formatBytes(status.FreedBytes))
		}
		return fmt.Sprintf("Уплотнение завершено · размер файла уменьшился на %s; выделенное место не измерено", formatBytes(status.FreedBytes))
	case vault.AutomaticCompactionFailed:
		return "Уплотнение не выполнено"
	default:
		return strings.TrimSpace(status.Reason)
	}
}

func formatStorageUsage(usage vault.StorageUsage) string {
	allocated := ""
	if usage.AllocatedBytesAvailable {
		allocated = " · выделено на диске " + formatBytes(usage.AllocatedBytes)
	}
	text := fmt.Sprintf("Файл %s%s · файлы %s · зашифрованные активные блоки %s\nОсвобождается %s · актуальные метаданные %s · история метаданных %s · после уплотнения %s · свободно нужно %s\nФрагментация %.1f%% · активных файлов %d · изменений после checkpoint %d",
		formatBytes(usage.LogicalBytes), allocated, formatBytes(usage.ActivePlaintextBytes), formatBytes(usage.ActiveEncryptedBlockBytes),
		formatBytes(usage.ReclaimableBytes), formatBytes(usage.CurrentMetadataBytes), formatBytes(usage.HistoricalMetadataBytes), formatBytes(usage.EstimatedCompactedBytes), formatBytes(usage.RequiredFreeBytes),
		usage.Fragmentation*100, usage.ActiveFileCount, usage.TransactionsAfterCheckpoint)
	if usage.UnknownBytes > 0 {
		text += fmt.Sprintf(" · не классифицировано %s", formatBytes(usage.UnknownBytes))
	}
	if usage.UncommittedTailBytes > 0 {
		text += fmt.Sprintf(" · неподтверждённый хвост %s", formatBytes(usage.UncommittedTailBytes))
	}
	return text
}

func formatBytes(value int64) string {
	if value < 0 {
		return "неизвестно"
	}
	units := []string{"Б", "КиБ", "МиБ", "ГиБ", "ТиБ", "ПиБ"}
	amount := float64(value)
	unit := 0
	for amount >= 1024 && unit < len(units)-1 {
		amount /= 1024
		unit++
	}
	if unit == 0 {
		return fmt.Sprintf("%d %s", value, units[unit])
	}
	return fmt.Sprintf("%.1f %s", amount, units[unit])
}
