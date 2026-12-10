package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const MaxEvidenceArtifactBytes int64 = 25 << 20

type EvidenceArtifact struct {
	StorageKey string
	SHA256     string
	SizeBytes  int64
	Created    bool
}

func StoreEvidenceArtifact(root, sourcePath string) (EvidenceArtifact, error) {
	root, objectsDir, err := prepareEvidenceRoot(root)
	if err != nil {
		return EvidenceArtifact{}, err
	}

	sourcePath = filepath.Clean(strings.TrimSpace(sourcePath))
	if sourcePath == "" || sourcePath == "." {
		return EvidenceArtifact{}, errors.New("evidence artifact path is required")
	}

	source, sourceInfo, err := openRegularFileNoSymlink(sourcePath)
	if err != nil {
		return EvidenceArtifact{}, fmt.Errorf("open evidence artifact: %w", err)
	}
	defer source.Close()

	if sourceInfo.Size() < 0 || sourceInfo.Size() > MaxEvidenceArtifactBytes {
		return EvidenceArtifact{}, fmt.Errorf(
			"evidence artifact must be between 0 and %d bytes",
			MaxEvidenceArtifactBytes,
		)
	}

	temp, err := os.CreateTemp(objectsDir, ".tmp-evidence-")
	if err != nil {
		return EvidenceArtifact{}, fmt.Errorf("create evidence temp file: %w", err)
	}
	tempPath := temp.Name()
	cleanupTemp := true
	defer func() {
		temp.Close()
		if cleanupTemp {
			os.Remove(tempPath)
		}
	}()

	if err := temp.Chmod(0o600); err != nil {
		return EvidenceArtifact{}, fmt.Errorf("restrict evidence temp permissions: %w", err)
	}

	hasher := sha256.New()
	written, err := io.Copy(
		io.MultiWriter(temp, hasher),
		io.LimitReader(source, MaxEvidenceArtifactBytes+1),
	)
	if err != nil {
		return EvidenceArtifact{}, fmt.Errorf("copy evidence artifact: %w", err)
	}
	if written > MaxEvidenceArtifactBytes {
		return EvidenceArtifact{}, fmt.Errorf(
			"evidence artifact exceeds %d bytes",
			MaxEvidenceArtifactBytes,
		)
	}
	if written != sourceInfo.Size() {
		return EvidenceArtifact{}, errors.New("evidence artifact changed while it was being copied")
	}

	afterInfo, err := source.Stat()
	if err != nil {
		return EvidenceArtifact{}, fmt.Errorf("stat evidence artifact after copy: %w", err)
	}
	pathInfo, err := os.Lstat(sourcePath)
	if err != nil {
		return EvidenceArtifact{}, fmt.Errorf("recheck evidence artifact path: %w", err)
	}
	if pathInfo.Mode()&os.ModeSymlink != 0 ||
		!pathInfo.Mode().IsRegular() ||
		!os.SameFile(sourceInfo, afterInfo) ||
		!os.SameFile(sourceInfo, pathInfo) ||
		afterInfo.Size() != written ||
		pathInfo.Size() != written ||
		!afterInfo.ModTime().Equal(pathInfo.ModTime()) {
		return EvidenceArtifact{}, errors.New("evidence artifact changed while it was being copied")
	}

	if err := temp.Sync(); err != nil {
		return EvidenceArtifact{}, fmt.Errorf("sync evidence artifact: %w", err)
	}
	if err := temp.Close(); err != nil {
		return EvidenceArtifact{}, fmt.Errorf("close evidence artifact: %w", err)
	}

	sum := hex.EncodeToString(hasher.Sum(nil))
	storageKey := path.Join("objects", sum)
	finalPath, err := evidenceArtifactPath(root, storageKey)
	if err != nil {
		return EvidenceArtifact{}, err
	}

	if _, err := os.Lstat(finalPath); err == nil {
		if err := verifyEvidenceFile(finalPath, sum, written); err != nil {
			return EvidenceArtifact{}, fmt.Errorf("existing evidence artifact is invalid: %w", err)
		}
		if err := os.Chmod(finalPath, 0o600); err != nil {
			return EvidenceArtifact{}, fmt.Errorf("restrict existing evidence permissions: %w", err)
		}
		return EvidenceArtifact{
			StorageKey: storageKey,
			SHA256:     sum,
			SizeBytes:  written,
			Created:    false,
		}, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return EvidenceArtifact{}, fmt.Errorf("inspect evidence destination: %w", err)
	}

	// Link the completed temp file into place instead of renaming it. Link
	// fails atomically if another process has already published the same
	// content, so an existing content-addressed object is never overwritten.
	if err := os.Link(tempPath, finalPath); err != nil {
		if errors.Is(err, os.ErrExist) {
			if err := verifyEvidenceFile(finalPath, sum, written); err != nil {
				return EvidenceArtifact{}, fmt.Errorf("existing evidence artifact is invalid: %w", err)
			}
			if err := os.Chmod(finalPath, 0o600); err != nil {
				return EvidenceArtifact{}, fmt.Errorf("restrict existing evidence permissions: %w", err)
			}
			return EvidenceArtifact{
				StorageKey: storageKey,
				SHA256:     sum,
				SizeBytes:  written,
				Created:    false,
			}, nil
		}
		return EvidenceArtifact{}, fmt.Errorf("store evidence artifact: %w", err)
	}
	if err := os.Remove(tempPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return EvidenceArtifact{}, fmt.Errorf("remove evidence temp file: %w", err)
	}
	cleanupTemp = false
	if err := os.Chmod(finalPath, 0o600); err != nil {
		return EvidenceArtifact{}, fmt.Errorf("restrict evidence permissions: %w", err)
	}

	return EvidenceArtifact{
		StorageKey: storageKey,
		SHA256:     sum,
		SizeBytes:  written,
		Created:    true,
	}, nil
}

func RemoveEvidenceArtifact(root, storageKey string) error {
	finalPath, err := evidenceArtifactPath(root, storageKey)
	if err != nil {
		return err
	}
	if err := os.Remove(finalPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove evidence artifact: %w", err)
	}
	return nil
}

func OpenEvidenceArtifact(root, storageKey string) (*os.File, error) {
	_, _, err := prepareEvidenceRoot(root)
	if err != nil {
		return nil, err
	}
	finalPath, err := evidenceArtifactPath(root, storageKey)
	if err != nil {
		return nil, err
	}
	file, info, err := openRegularFileNoSymlink(finalPath)
	if err != nil {
		return nil, fmt.Errorf("open stored evidence artifact: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		file.Close()
		return nil, errors.New("stored evidence artifact permissions are too broad")
	}
	return file, nil
}

func prepareEvidenceRoot(root string) (string, string, error) {
	root = filepath.Clean(strings.TrimSpace(root))
	if root == "" || root == "." {
		return "", "", errors.New("evidence store directory is required")
	}
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return "", "", fmt.Errorf("resolve evidence store directory: %w", err)
	}

	if err := os.MkdirAll(absoluteRoot, 0o700); err != nil {
		return "", "", fmt.Errorf("create evidence store directory: %w", err)
	}
	rootInfo, err := os.Lstat(absoluteRoot)
	if err != nil {
		return "", "", fmt.Errorf("inspect evidence store directory: %w", err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return "", "", errors.New("evidence store directory must be a real directory")
	}
	if err := os.Chmod(absoluteRoot, 0o700); err != nil {
		return "", "", fmt.Errorf("restrict evidence store permissions: %w", err)
	}

	objectsDir := filepath.Join(absoluteRoot, "objects")
	if err := os.MkdirAll(objectsDir, 0o700); err != nil {
		return "", "", fmt.Errorf("create evidence objects directory: %w", err)
	}
	objectsInfo, err := os.Lstat(objectsDir)
	if err != nil {
		return "", "", fmt.Errorf("inspect evidence objects directory: %w", err)
	}
	if objectsInfo.Mode()&os.ModeSymlink != 0 || !objectsInfo.IsDir() {
		return "", "", errors.New("evidence objects path must be a real directory")
	}
	if err := os.Chmod(objectsDir, 0o700); err != nil {
		return "", "", fmt.Errorf("restrict evidence objects permissions: %w", err)
	}
	return absoluteRoot, objectsDir, nil
}

func evidenceArtifactPath(root, storageKey string) (string, error) {
	root, err := filepath.Abs(filepath.Clean(strings.TrimSpace(root)))
	if err != nil {
		return "", fmt.Errorf("resolve evidence store directory: %w", err)
	}
	if root == "" {
		return "", errors.New("evidence store directory is required")
	}

	storageKey = strings.TrimSpace(storageKey)
	if storageKey == "" || len(storageKey) > maxEvidenceStorageKey {
		return "", errors.New("invalid evidence storage key")
	}
	if strings.ContainsRune(storageKey, 0) || strings.Contains(storageKey, "\\") {
		return "", errors.New("invalid evidence storage key")
	}
	if path.IsAbs(storageKey) || path.Clean(storageKey) != storageKey {
		return "", errors.New("evidence storage key must be a clean relative path")
	}
	parts := strings.Split(storageKey, "/")
	if len(parts) != 2 || parts[0] != "objects" || !validSHA256(parts[1]) {
		return "", errors.New("evidence storage key must identify an objects/<sha256> artifact")
	}

	finalPath := filepath.Join(root, "objects", parts[1])
	relative, err := filepath.Rel(root, finalPath)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", errors.New("evidence storage key escapes the evidence store")
	}
	return finalPath, nil
}

func openRegularFileNoSymlink(filename string) (*os.File, os.FileInfo, error) {
	before, err := os.Lstat(filename)
	if err != nil {
		return nil, nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return nil, nil, errors.New("path must be a regular file, not a symlink")
	}
	file, err := os.OpenFile(filename, os.O_RDONLY, 0)
	if err != nil {
		return nil, nil, err
	}
	after, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	if !os.SameFile(before, after) {
		file.Close()
		return nil, nil, errors.New("file changed while it was being opened")
	}
	return file, after, nil
}

func verifyEvidenceFile(filename, expectedSHA string, expectedSize int64) error {
	file, info, err := openRegularFileNoSymlink(filename)
	if err != nil {
		return err
	}
	defer file.Close()
	if info.Size() != expectedSize {
		return errors.New("evidence artifact size does not match")
	}
	hasher := sha256.New()
	written, err := io.Copy(hasher, io.LimitReader(file, expectedSize+1))
	if err != nil {
		return fmt.Errorf("hash evidence artifact: %w", err)
	}
	if written != expectedSize {
		return errors.New("evidence artifact size does not match")
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	if actual != expectedSHA {
		return errors.New("evidence artifact hash does not match")
	}
	return nil
}

func validSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}
