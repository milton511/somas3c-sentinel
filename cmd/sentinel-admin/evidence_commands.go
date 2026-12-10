package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"somas3c-sentinel/internal/store"
)

func evidenceCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "add":
		return addEvidenceCommand(ctx, args[1:])
	case "approve":
		return approveEvidenceCommand(ctx, args[1:])
	case "show":
		return showEvidenceCommand(ctx, args[1:])
	case "list":
		return listEvidenceCommand(ctx, args[1:])
	case "verify":
		return verifyEvidenceCommand(ctx, args[1:])
	default:
		return usage()
	}
}

func evidenceDirectory() string {
	dir := strings.TrimSpace(os.Getenv("SENTINEL_EVIDENCE_DIR"))
	if dir == "" {
		return "evidence"
	}
	return dir
}

func parseCommaIDs(flagName, raw string, requiredValue bool) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if requiredValue {
			return nil, fmt.Errorf("--%s is required", flagName)
		}
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	ids := make([]string, 0, len(parts))
	for _, part := range parts {
		id := strings.TrimSpace(part)
		if id == "" {
			return nil, fmt.Errorf("--%s must contain comma-separated, non-empty IDs", flagName)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func addEvidenceCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("evidence add", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	task := fs.String("task", "", "Task ID")
	findingsRaw := fs.String("findings", "", "Comma-separated finding IDs")
	artifactPath := fs.String("artifact", "", "Artifact file to preserve")
	evidenceType := fs.String("type", "", "Evidence type")
	mediaType := fs.String("media-type", "application/octet-stream", "Artifact media type")
	collectedAtRaw := fs.String("collected-at", "", "RFC3339 collection time")
	metadataRaw := fs.String("metadata", "{}", "Reproducibility metadata JSON object")
	evidenceDir := fs.String("evidence-dir", evidenceDirectory(), "Evidence store directory")
	actor := fs.String("actor", "", "Operator label for audit")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"engagement", *engagement},
		struct{ name, value string }{"task", *task},
		struct{ name, value string }{"findings", *findingsRaw},
		struct{ name, value string }{"artifact", *artifactPath},
		struct{ name, value string }{"type", *evidenceType},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}
	findingIDs, err := parseCommaIDs("findings", *findingsRaw, true)
	if err != nil {
		return err
	}
	collectedAt := time.Now().UTC()
	if strings.TrimSpace(*collectedAtRaw) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(*collectedAtRaw))
		if err != nil {
			return fmt.Errorf("--collected-at must be RFC3339: %w", err)
		}
		collectedAt = parsed
	}
	if !json.Valid([]byte(*metadataRaw)) {
		return errors.New("--metadata must be a JSON object")
	}

	artifact, err := store.StoreEvidenceArtifact(*evidenceDir, *artifactPath)
	if err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		if artifact.Created {
			_ = store.RemoveEvidenceArtifact(*evidenceDir, artifact.StorageKey)
		}
		return err
	}
	defer s.Close()

	id, err := s.CreateEvidence(ctx, store.CreateEvidenceInput{
		ActorID:      *actor,
		EngagementID: *engagement,
		TaskID:       *task,
		FindingIDs:   findingIDs,
		StorageKey:   artifact.StorageKey,
		SHA256:       artifact.SHA256,
		SizeBytes:    artifact.SizeBytes,
		MediaType:    *mediaType,
		EvidenceType: *evidenceType,
		CollectedAt:  collectedAt,
		MetadataJSON: json.RawMessage(*metadataRaw),
	})
	if err != nil {
		if artifact.Created {
			_ = s.RemoveUnreferencedEvidenceArtifact(ctx, *evidenceDir, artifact.StorageKey)
		}
		return err
	}

	fmt.Println("Evidence created:", id)
	fmt.Println("Approval status: pending")
	fmt.Println("SHA-256:", artifact.SHA256)
	fmt.Println("Size:", artifact.SizeBytes)
	fmt.Println("Storage key:", artifact.StorageKey)
	return nil
}

func approveEvidenceCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("evidence approve", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	id := fs.String("id", "", "Evidence ID")
	reason := fs.String("reason", "", "Approval reason")
	actor := fs.String("actor", "", "Approver label for audit")
	evidenceDir := fs.String("evidence-dir", evidenceDirectory(), "Evidence store directory")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"engagement", *engagement},
		struct{ name, value string }{"id", *id},
		struct{ name, value string }{"reason", *reason},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	if err := s.ApproveEvidence(ctx, *actor, *engagement, *id, *reason, *evidenceDir); err != nil {
		return err
	}
	fmt.Println("Evidence approved:", *id)
	return nil
}

func showEvidenceCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("evidence show", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	id := fs.String("id", "", "Evidence ID")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"engagement", *engagement},
		struct{ name, value string }{"id", *id},
	); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	record, err := s.GetEvidence(ctx, *engagement, *id)
	if err != nil {
		return err
	}
	fmt.Println("EVIDENCE DETAILS")
	fmt.Println("ID:", record.ID)
	fmt.Println("Engagement:", record.EngagementID)
	fmt.Println("Task:", record.TaskID)
	fmt.Println("Type:", record.EvidenceType)
	fmt.Println("Media type:", record.MediaType)
	fmt.Println("SHA-256:", record.SHA256)
	fmt.Println("Size:", record.SizeBytes)
	fmt.Println("Storage key:", record.StorageKey)
	fmt.Println("Collected:", record.CollectedAt)
	fmt.Println("Approval:", record.ApprovalStatus)
	fmt.Println("Approved by:", record.ApprovedBy)
	fmt.Println("Approved at:", record.ApprovedAt)
	fmt.Println("Approval reason:", record.ApprovalReason)
	fmt.Println("Metadata:", string(record.MetadataJSON))
	fmt.Println("Findings:")
	for _, findingID := range record.FindingIDs {
		fmt.Println(" -", findingID)
	}
	return nil
}

func listEvidenceCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("evidence list", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	task := fs.String("task", "", "Task ID")
	finding := fs.String("finding", "", "Finding ID")
	evidenceType := fs.String("type", "", "Evidence type")
	approval := fs.String("approval", "", "pending or approved")
	limit := fs.Int("limit", 100, "Maximum results")
	offset := fs.Int("offset", 0, "Result offset")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"engagement", *engagement},
	); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	records, err := s.ListEvidence(ctx, *engagement, store.EvidenceFilter{
		TaskID:         *task,
		FindingID:      *finding,
		EvidenceType:   *evidenceType,
		ApprovalStatus: *approval,
		Limit:          *limit,
		Offset:         *offset,
	})
	if err != nil {
		return err
	}
	if len(records) == 0 {
		fmt.Println("No evidence found")
		return nil
	}
	for _, record := range records {
		fmt.Printf("%s  %s  %d bytes  approval=%s  findings=%s  sha256=%s\n",
			record.ID, record.EvidenceType, record.SizeBytes,
			record.ApprovalStatus, strings.Join(record.FindingIDs, ","),
			record.SHA256)
	}
	fmt.Println("Evidence records:", len(records))
	return nil
}

func verifyEvidenceCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("evidence verify", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	id := fs.String("id", "", "Evidence ID")
	artifactPath := fs.String("artifact", "", "Artifact file to compare")
	evidenceDir := fs.String("evidence-dir", evidenceDirectory(), "Evidence store directory")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"engagement", *engagement},
		struct{ name, value string }{"id", *id},
	); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	record, err := s.GetEvidence(ctx, *engagement, *id)
	if err != nil {
		return err
	}

	var artifact *os.File
	if strings.TrimSpace(*artifactPath) == "" {
		artifact, err = store.OpenEvidenceArtifact(*evidenceDir, record.StorageKey)
	} else {
		info, lstatErr := os.Lstat(*artifactPath)
		if lstatErr != nil {
			return lstatErr
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("artifact must be a regular file, not a symlink")
		}
		artifact, err = os.Open(*artifactPath)
	}
	if err != nil {
		return err
	}
	defer artifact.Close()

	integrity, err := s.VerifyEvidence(ctx, *engagement, *id, artifact)
	if err != nil {
		return err
	}
	fmt.Println("Expected SHA-256:", integrity.ExpectedSHA256)
	fmt.Println("Actual SHA-256:  ", integrity.ActualSHA256)
	fmt.Println("Expected size:", integrity.ExpectedSize)
	fmt.Println("Actual size:  ", integrity.ActualSize)
	if !integrity.Matches {
		return errors.New("evidence artifact does not match its recorded content")
	}
	fmt.Println("Integrity: OK")
	return nil
}
