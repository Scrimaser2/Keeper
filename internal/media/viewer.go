package media

import (
	"bytes"
	"fmt"
	"image"
	_ "image/png"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

type Viewer struct{}

// DecodeImage uses macOS ImageIO as a fallback for formats that Go's image
// decoders do not support, while keeping the encrypted source streamed to disk.
func DecodeImage(name string, source io.Reader, maxPixels int64, maxDimension int) (image.Image, error) {
	helper, err := helperPath()
	if err != nil {
		return nil, err
	}
	directory, lease, cleanup, err := createPrivateTempDirectory("library-image-decode-")
	if err != nil {
		return nil, err
	}
	defer cleanup()
	contentDirectory := filepath.Join(directory, "content")
	if err := os.Mkdir(contentDirectory, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(contentDirectory, filepath.Base(name))
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	_, copyErr := io.Copy(file, source)
	closeErr := file.Close()
	if copyErr != nil {
		return nil, copyErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	command := exec.Command(helper, "thumbnail", path, directory, strconv.FormatInt(maxPixels, 10), strconv.Itoa(maxDimension))
	inheritTempLease(command, lease)
	output, err := command.Output()
	if err != nil {
		return nil, fmt.Errorf("macOS image decoder failed: %w", err)
	}
	decoded, _, err := image.Decode(bytes.NewReader(output))
	return decoded, err
}

func (Viewer) Open(kind, name string, data io.ReadCloser) error {
	if data == nil {
		return fmt.Errorf("missing item data")
	}
	defer data.Close()
	helper, err := helperPath()
	if err != nil {
		return err
	}
	directory, lease, cleanup, err := createPrivateTempDirectory("library-preview-")
	if err != nil {
		return err
	}
	contentDirectory := filepath.Join(directory, "content")
	if err := os.Mkdir(contentDirectory, 0700); err != nil {
		cleanup()
		return err
	}
	path := filepath.Join(contentDirectory, filepath.Base(name))
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		cleanup()
		return err
	}
	_, copyErr := io.Copy(file, data)
	closeErr := file.Close()
	if copyErr != nil {
		cleanup()
		return copyErr
	}
	if closeErr != nil {
		cleanup()
		return closeErr
	}
	command := exec.Command(helper, kind, path, directory)
	inheritTempLease(command, lease)
	if err := command.Start(); err != nil {
		cleanup()
		return err
	}
	go func() {
		_ = command.Wait()
		cleanup()
	}()
	return nil
}

func helperPath() (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", err
	}
	contents := filepath.Dir(filepath.Dir(executable))
	helper := filepath.Join(contents, "Helpers", "LibraryMediaViewer")
	if _, err := os.Stat(helper); err != nil {
		return "", fmt.Errorf("embedded media viewer is unavailable: %w", err)
	}
	return helper, nil
}
