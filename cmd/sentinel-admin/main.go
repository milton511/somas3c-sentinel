package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"somas3c-sentinel/internal/store"
)

const maxAuthorizationFileSize = 25 * 1024 * 1024

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return usage()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	switch args[0] {
	case "engagement":
		if len(args) < 2 {
			return usage()
		}
		switch args[1] {
		case "create":
			return createEngagement(ctx, args[2:])
		case "activate":
			return activateEngagement(ctx, args[2:])
		case "run":
			return runEngagement(ctx, args[2:])
		default:
			return usage()
		}

	case "authorization":
		if len(args) < 2 {
			return usage()
		}
		switch args[1] {
		case "add":
			return addAuthorization(ctx, args[2:])
		case "approve":
			return approveAuthorization(ctx, args[2:])
		case "revoke":
			return revokeAuthorization(ctx, args[2:])
		default:
			return usage()
		}

	case "scope":
		if len(args) < 2 {
			return usage()
		}
		switch args[1] {
		case "add":
			return addScope(ctx, args[2:])
		case "approve":
			return approveScope(ctx, args[2:])
		case "revoke":
			return revokeScope(ctx, args[2:])
		default:
			return usage()
		}

	case "task":
		if len(args) < 2 {
			return usage()
		}
		switch args[1] {
		case "create":
			return createTaskCommand(ctx, args[2:])
		case "show":
			return showTaskCommand(ctx, args[2:])
		case "queue":
			return queueTaskCommand(ctx, args[2:])
		case "cancel":
			return cancelTaskCommand(ctx, args[2:])
		case "request-cancel":
			return requestTaskCancellationCommand(ctx, args[2:])
		default:
			return usage()
		}

	case "execution":
		if len(args) < 2 {
			return usage()
		}
		return executionCommand(ctx, args[1:])

	case "finding":
		return findingCommand(ctx, args[1:])

	case "evidence":
		return evidenceCommand(ctx, args[1:])

	case "observation":
		return observationCommand(ctx, args[1:])

	case "hypothesis":
		return hypothesisCommand(ctx, args[1:])

	case "retest":
		return retestCommand(ctx, args[1:])

	case "tool":
		return toolCommand(ctx, args[1:])

	case "audit":
		if len(args) == 2 && args[1] == "verify" {
			return verifyAudit(ctx)
		}
		return usage()

	default:
		return usage()
	}
}

func usage() error {
	return errors.New(`Usage:
  sentinel-admin engagement create --name NAME --actor OPERATOR [--client CLIENT] [--purpose PURPOSE]
  sentinel-admin engagement activate --id ID --actor OPERATOR
  sentinel-admin engagement run --engagement-id ID --initial-findings FILE [--max-iterations 10] [--planner-endpoint URL]

  sentinel-admin authorization add --engagement ID --document FILE --signed-by NAME --starts RFC3339 --expires RFC3339 --actor OPERATOR
  sentinel-admin authorization approve --id AUTH_ID --actor APPROVER
  sentinel-admin authorization revoke --id AUTH_ID --actor OPERATOR --reason REASON

  sentinel-admin scope add --engagement ID --kind domain|ip|cidr --value VALUE --ports 443,80 --actor OPERATOR
  sentinel-admin scope approve --id SCOPE_ID --actor APPROVER
  sentinel-admin scope revoke --id SCOPE_ID --actor OPERATOR --reason REASON

  sentinel-admin task create --engagement ID --authorization AUTH_ID --title TITLE --phase PHASE --scope-assets ID1,ID2 --actor OPERATOR [--priority 50]
  sentinel-admin task show --id TASK_ID
  sentinel-admin task queue --id TASK_ID --actor OPERATOR
  sentinel-admin task cancel --id TASK_ID --actor OPERATOR --reason REASON
  sentinel-admin task request-cancel --id TASK_ID --actor OPERATOR --reason REASON

  sentinel-admin execution status
  sentinel-admin execution enable --actor OPERATOR
  sentinel-admin execution disable --actor OPERATOR
  sentinel-admin execution kill --actor OPERATOR --reason REASON
  sentinel-admin execution clear-kill-switch --actor OPERATOR --reason REASON
  sentinel-admin execution recover-expired --actor OPERATOR
  sentinel-admin execution grant-budget --run RUN_ID --budget N --actor OPERATOR
  sentinel-admin execution revoke-budget --run RUN_ID --reason REASON --actor OPERATOR
  sentinel-admin execution set-budget-cap --engagement ID --cap N --actor OPERATOR
  sentinel-admin execution budget-status --run RUN_ID

  sentinel-admin finding create --engagement ID --task ID --title TITLE --class CLASS --severity SEVERITY --actor OPERATOR [--asset ASSET_ID] [--hypothesis ID] [--confidence 0.0] [--description TEXT] [--cwe CWE] [--cvss VECTOR] [--remediation TEXT]
  sentinel-admin finding show --engagement ID --id FINDING_ID
  sentinel-admin finding list --engagement ID [--task ID] [--asset ID] [--status STATUS] [--validation STATE] [--severity SEVERITY]
  sentinel-admin finding validate --engagement ID --id FINDING_ID --state suspected|validated|rejected|inconclusive --actor OPERATOR [--note TEXT] [--evidence-dir DIR]
  sentinel-admin finding status --engagement ID --id FINDING_ID --status candidate|accepted|fixed|retest_required --actor OPERATOR [--reason TEXT]
  sentinel-admin finding history --engagement ID --id FINDING_ID

  sentinel-admin evidence add --engagement ID --task ID --findings FINDING_ID1,FINDING_ID2 --artifact FILE --type TYPE --actor OPERATOR [--media-type TYPE] [--collected-at RFC3339] [--metadata JSON] [--evidence-dir DIR]
  sentinel-admin evidence approve --engagement ID --id EVIDENCE_ID --reason TEXT --actor OPERATOR [--evidence-dir DIR]
  sentinel-admin evidence show --engagement ID --id EVIDENCE_ID
  sentinel-admin evidence list --engagement ID [--task ID] [--finding ID] [--type TYPE] [--approval pending|approved]
  sentinel-admin evidence verify --engagement ID --id EVIDENCE_ID [--artifact FILE] [--evidence-dir DIR]

  sentinel-admin observation add --engagement ID --task ID --source SOURCE --type TYPE --value VALUE --actor OPERATOR [--asset ID] [--tool-invocation ID] [--confidence 1.0]
  sentinel-admin observation list --engagement ID [--task ID] [--asset ID] [--source SOURCE] [--type TYPE]

  sentinel-admin hypothesis create --engagement ID --task ID --title TITLE --class CLASS --actor OPERATOR [--asset ID] [--description TEXT] [--confidence 0.0] [--observations ID1,ID2]
  sentinel-admin hypothesis show --engagement ID --id HYPOTHESIS_ID
  sentinel-admin hypothesis list --engagement ID [--task ID] [--asset ID] [--status STATUS]
  sentinel-admin hypothesis link-observation --engagement ID --id HYPOTHESIS_ID --observation OBSERVATION_ID --actor OPERATOR [--relationship supports|contradicts]
  sentinel-admin hypothesis status --engagement ID --id HYPOTHESIS_ID --status STATUS --actor OPERATOR [--reason TEXT]

  sentinel-admin retest record --engagement ID --finding FINDING_ID --result pending|reproduced|not_reproduced|inconclusive --tested-by NAME --actor OPERATOR [--task ID] [--notes TEXT] [--finding-status STATUS]
  sentinel-admin retest list --engagement ID [--finding FINDING_ID]

  sentinel-admin tool show --engagement ID --id INVOCATION_ID
  sentinel-admin tool list --engagement ID [--task ID] [--status STATUS]

  sentinel-admin audit verify

Database path defaults to data/sentinel.db; override with SENTINEL_DB=/path/to/file.db
Evidence directory defaults to evidence; override with SENTINEL_EVIDENCE_DIR=/path/to/dir`)
}

func openStore() (*store.Store, error) {
	path := os.Getenv("SENTINEL_DB")
	if path == "" {
		path = "data/sentinel.db"
	}
	return store.Open(path)
}

func parseFlags(name string, args []string) (*flag.FlagSet, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() != 0 {
		return nil, fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
	}
	return fs, nil
}

func required(values ...struct{ name, value string }) error {
	for _, v := range values {
		if strings.TrimSpace(v.value) == "" {
			return fmt.Errorf("--%s is required", v.name)
		}
	}
	return nil
}

func createEngagement(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("engagement create", flag.ContinueOnError)
	name := fs.String("name", "", "Engagement name")
	client := fs.String("client", "", "Client or internal team")
	purpose := fs.String("purpose", "", "Authorized purpose")
	actor := fs.String("actor", "", "Operator label for audit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"name", *name},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	id, err := s.CreateEngagement(ctx, *actor, store.EngagementInput{
		Name: *name, Client: *client, Purpose: *purpose,
	})
	if err != nil {
		return err
	}
	fmt.Println("Engagement created:", id)
	fmt.Println("Status: draft")
	return nil
}

func hashAuthorizationFile(path string) (string, string, error) {
	if strings.TrimSpace(path) == "" {
		return "", "", errors.New("authorization document path is required")
	}

	before, err := os.Lstat(path)
	if err != nil {
		return "", "", fmt.Errorf("inspect authorization document: %w", err)
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return "", "", errors.New("authorization document must be a regular file, not a symlink")
	}
	if before.Size() <= 0 || before.Size() > maxAuthorizationFileSize {
		return "", "", errors.New("authorization document must be between 1 byte and 25 MiB")
	}

	f, err := os.Open(path)
	if err != nil {
		return "", "", err
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil {
		return "", "", err
	}
	if !os.SameFile(before, opened) {
		return "", "", errors.New("authorization document changed during open")
	}

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxAuthorizationFileSize+1))
	if err != nil {
		return "", "", fmt.Errorf("hash authorization document: %w", err)
	}
	if n != opened.Size() || n > maxAuthorizationFileSize {
		return "", "", errors.New("authorization document changed or exceeded size limit while being read")
	}

	after, err := f.Stat()
	if err != nil {
		return "", "", err
	}
	if after.Size() != opened.Size() || !after.ModTime().Equal(opened.ModTime()) {
		return "", "", errors.New("authorization document changed while being hashed")
	}

	return filepath.Base(path), hex.EncodeToString(h.Sum(nil)), nil
}

func parseTimeFlag(name, value string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("--%s must be RFC3339, for example 2026-12-05T15:00:00+03:00", name)
	}
	return t.UTC(), nil
}

func addAuthorization(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("authorization add", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	document := fs.String("document", "", "Authorization document path")
	signedBy := fs.String("signed-by", "", "Name of document signer")
	starts := fs.String("starts", "", "Authorization start timestamp")
	expires := fs.String("expires", "", "Authorization expiry timestamp")
	actor := fs.String("actor", "", "Operator label for audit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"engagement", *engagement},
		struct{ name, value string }{"document", *document},
		struct{ name, value string }{"signed-by", *signedBy},
		struct{ name, value string }{"starts", *starts},
		struct{ name, value string }{"expires", *expires},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}

	startTime, err := parseTimeFlag("starts", *starts)
	if err != nil {
		return err
	}
	expiryTime, err := parseTimeFlag("expires", *expires)
	if err != nil {
		return err
	}
	documentRef, digest, err := hashAuthorizationFile(*document)
	if err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	id, err := s.AddAuthorization(ctx, *actor, store.AuthorizationInput{
		EngagementID:   *engagement,
		DocumentRef:    documentRef,
		DocumentSHA256: digest,
		SignedBy:       *signedBy,
		StartsAt:       startTime,
		ExpiresAt:      expiryTime,
	})
	if err != nil {
		return err
	}

	fmt.Println("Authorization registered:", id)
	fmt.Println("Status: pending approval")
	fmt.Println("Document:", documentRef)
	fmt.Println("SHA-256:", digest)
	return nil
}

func approveAuthorization(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("authorization approve", flag.ContinueOnError)
	id := fs.String("id", "", "Authorization ID")
	actor := fs.String("actor", "", "Approver label for audit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := required(
		struct{ name, value string }{"id", *id},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}
	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.ApproveAuthorization(ctx, *actor, *id); err != nil {
		return err
	}
	fmt.Println("Authorization approved:", *id)
	return nil
}

func revokeAuthorization(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("authorization revoke", flag.ContinueOnError)
	id := fs.String("id", "", "Authorization ID")
	actor := fs.String("actor", "", "Operator label for audit")
	reason := fs.String("reason", "", "Reason for revocation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := required(
		struct{ name, value string }{"id", *id},
		struct{ name, value string }{"actor", *actor},
		struct{ name, value string }{"reason", *reason},
	); err != nil {
		return err
	}
	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.RevokeAuthorization(ctx, *actor, *id, *reason); err != nil {
		return err
	}
	fmt.Println("Authorization revoked:", *id)
	return nil
}

func parsePorts(raw string) ([]int, error) {
	var ports []int
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			return nil, errors.New("ports must be comma-separated integers, for example 443,8443")
		}
		port, err := strconv.Atoi(item)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid TCP port: %q", item)
		}
		ports = append(ports, port)
	}
	return ports, nil
}

func addScope(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("scope add", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	kind := fs.String("kind", "", "domain, ip, or cidr")
	value := fs.String("value", "", "Exact domain, IP or CIDR")
	portsRaw := fs.String("ports", "", "Explicit TCP port list, e.g. 443,8443")
	actor := fs.String("actor", "", "Operator label for audit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := required(
		struct{ name, value string }{"engagement", *engagement},
		struct{ name, value string }{"kind", *kind},
		struct{ name, value string }{"value", *value},
		struct{ name, value string }{"ports", *portsRaw},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}

	ports, err := parsePorts(*portsRaw)
	if err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	id, err := s.AddScopeAsset(ctx, *actor, store.ScopeInput{
		EngagementID: *engagement,
		Kind:         *kind,
		Value:        *value,
		Ports:        ports,
	})
	if err != nil {
		return err
	}
	fmt.Println("Scope asset registered:", id)
	fmt.Println("Status: pending separate approval")
	return nil
}

func approveScope(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("scope approve", flag.ContinueOnError)
	id := fs.String("id", "", "Scope asset ID")
	actor := fs.String("actor", "", "Approver label for audit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := required(
		struct{ name, value string }{"id", *id},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}
	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.ApproveScopeAsset(ctx, *actor, *id); err != nil {
		return err
	}
	fmt.Println("Scope asset approved:", *id)
	return nil
}

func revokeScope(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("scope revoke", flag.ContinueOnError)
	id := fs.String("id", "", "Scope asset ID")
	actor := fs.String("actor", "", "Operator label for audit")
	reason := fs.String("reason", "", "Reason for revocation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := required(
		struct{ name, value string }{"id", *id},
		struct{ name, value string }{"actor", *actor},
		struct{ name, value string }{"reason", *reason},
	); err != nil {
		return err
	}
	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.RevokeScopeAsset(ctx, *actor, *id, *reason); err != nil {
		return err
	}
	fmt.Println("Scope asset revoked:", *id)
	return nil
}

func verifyAudit(ctx context.Context) error {
	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	count, err := s.VerifyAuditChain(ctx)
	if err != nil {
		return fmt.Errorf("AUDIT VERIFICATION FAILED: %w", err)
	}
	fmt.Println("AUDIT CHAIN VERIFIED")
	fmt.Println("Events checked:", count)
	fmt.Println("Integrity: OK")
	return nil
}

func parseTaskScopeIDs(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("--scope-assets is required")
	}

	parts := strings.Split(raw, ",")
	ids := make([]string, 0, len(parts))
	for _, part := range parts {
		id := strings.TrimSpace(part)
		if id == "" {
			return nil, errors.New("--scope-assets must contain comma-separated, non-empty IDs")
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func createTaskCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("task create", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	authorization := fs.String("authorization", "", "Approved authorization ID")
	title := fs.String("title", "", "Task title")
	phase := fs.String("phase", "", "Task phase")
	scopeAssets := fs.String("scope-assets", "", "Comma-separated approved scope asset IDs")
	actor := fs.String("actor", "", "Operator label for audit")
	priority := fs.Int("priority", 50, "Priority from 0 to 100")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"engagement", *engagement},
		struct{ name, value string }{"authorization", *authorization},
		struct{ name, value string }{"title", *title},
		struct{ name, value string }{"phase", *phase},
		struct{ name, value string }{"scope-assets", *scopeAssets},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}

	scopeIDs, err := parseTaskScopeIDs(*scopeAssets)
	if err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	id, err := s.CreateTask(ctx, *actor, store.TaskInput{
		EngagementID:    *engagement,
		AuthorizationID: *authorization,
		Title:           *title,
		Phase:           *phase,
		Priority:        *priority,
		ScopeAssetIDs:   scopeIDs,
	})
	if err != nil {
		return err
	}

	fmt.Println("Task created:", id)
	fmt.Println("Status: draft")
	fmt.Println("Phase:", *phase)
	fmt.Println("Scope assets:", len(scopeIDs))
	return nil
}

func showTaskCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("task show", flag.ContinueOnError)
	id := fs.String("id", "", "Task ID")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"id", *id},
	); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	task, err := s.GetTask(ctx, *id)
	if err != nil {
		return err
	}

	fmt.Println("TASK DETAILS")
	fmt.Println("ID:", task.ID)
	fmt.Println("Engagement:", task.EngagementID)
	fmt.Println("Authorization:", task.AuthorizationID)
	fmt.Println("Title:", task.Title)
	fmt.Println("Phase:", task.Phase)
	fmt.Println("Status:", task.Status)
	fmt.Println("Priority:", task.Priority)
	fmt.Println("Created:", task.CreatedAt)
	fmt.Println("Updated:", task.UpdatedAt)
	fmt.Println("Scope assets:")
	for _, scopeID := range task.ScopeAssetIDs {
		fmt.Println(" -", scopeID)
	}
	return nil
}

func queueTaskCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("task queue", flag.ContinueOnError)
	id := fs.String("id", "", "Task ID")
	actor := fs.String("actor", "", "Operator label for audit")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"id", *id},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	if err := s.QueueTask(ctx, *actor, *id); err != nil {
		return err
	}

	fmt.Println("Task queued:", *id)
	fmt.Println("Execution: NOT STARTED")
	return nil
}

func cancelTaskCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("task cancel", flag.ContinueOnError)
	id := fs.String("id", "", "Task ID")
	actor := fs.String("actor", "", "Operator label for audit")
	reason := fs.String("reason", "", "Cancellation reason")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"id", *id},
		struct{ name, value string }{"actor", *actor},
		struct{ name, value string }{"reason", *reason},
	); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	if err := s.CancelTask(ctx, *actor, *id, *reason); err != nil {
		return err
	}

	fmt.Println("Task cancelled:", *id)
	return nil
}
