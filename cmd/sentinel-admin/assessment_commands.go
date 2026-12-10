package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"

	"somas3c-sentinel/internal/store"
)

func findingCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "create":
		return createFindingCommand(ctx, args[1:])
	case "show":
		return showFindingCommand(ctx, args[1:])
	case "list":
		return listFindingsCommand(ctx, args[1:])
	case "validate":
		return validateFindingCommand(ctx, args[1:])
	case "status":
		return statusFindingCommand(ctx, args[1:])
	case "history":
		return findingHistoryCommand(ctx, args[1:])
	default:
		return usage()
	}
}

func createFindingCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("finding create", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	task := fs.String("task", "", "Task ID")
	asset := fs.String("asset", "", "Asset ID")
	hypothesis := fs.String("hypothesis", "", "Hypothesis ID")
	title := fs.String("title", "", "Finding title")
	description := fs.String("description", "", "Finding description")
	class := fs.String("class", "", "Vulnerability class")
	severity := fs.String("severity", "", "info, low, medium, high, or critical")
	confidence := fs.Float64("confidence", 0.0, "Confidence from 0.0 to 1.0")
	cwe := fs.String("cwe", "", "CWE identifier")
	cvss := fs.String("cvss", "", "CVSS vector")
	remediation := fs.String("remediation", "", "Remediation guidance")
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
		struct{ name, value string }{"title", *title},
		struct{ name, value string }{"class", *class},
		struct{ name, value string }{"severity", *severity},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	id, err := s.CreateFinding(ctx, store.CreateFindingInput{
		ActorID:            *actor,
		EngagementID:       *engagement,
		TaskID:             *task,
		AssetID:            *asset,
		HypothesisID:       *hypothesis,
		Title:              *title,
		Description:        *description,
		VulnerabilityClass: *class,
		Severity:           *severity,
		Confidence:         *confidence,
		CWE:                *cwe,
		CVSSVector:         *cvss,
		Remediation:        *remediation,
	})
	if err != nil {
		return err
	}

	fmt.Println("Finding created:", id)
	fmt.Println("Status: candidate")
	fmt.Println("Validation: suspected")
	return nil
}

func showFindingCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("finding show", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	id := fs.String("id", "", "Finding ID")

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

	finding, err := s.GetFinding(ctx, *engagement, *id)
	if err != nil {
		return err
	}
	fmt.Println("FINDING DETAILS")
	fmt.Println("ID:", finding.ID)
	fmt.Println("Engagement:", finding.EngagementID)
	fmt.Println("Task:", finding.TaskID)
	fmt.Println("Asset:", finding.AssetID)
	fmt.Println("Hypothesis:", finding.HypothesisID)
	fmt.Println("Title:", finding.Title)
	fmt.Println("Class:", finding.VulnerabilityClass)
	fmt.Println("Severity:", finding.Severity)
	fmt.Println("Status:", finding.Status)
	fmt.Println("Validation:", finding.ValidationState)
	fmt.Println("Confidence:", finding.Confidence)
	fmt.Println("CWE:", finding.CWE)
	fmt.Println("CVSS:", finding.CVSSVector)
	fmt.Println("Description:", finding.Description)
	fmt.Println("Remediation:", finding.Remediation)
	fmt.Println("Created:", finding.CreatedAt)
	fmt.Println("Updated:", finding.UpdatedAt)
	fmt.Println("Evidence:")
	for _, evidenceID := range finding.EvidenceIDs {
		fmt.Println(" -", evidenceID)
	}
	return nil
}

func listFindingsCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("finding list", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	task := fs.String("task", "", "Task ID")
	asset := fs.String("asset", "", "Asset ID")
	status := fs.String("status", "", "candidate, accepted, fixed, or retest_required")
	validation := fs.String("validation", "", "suspected, validated, rejected, or inconclusive")
	severity := fs.String("severity", "", "info, low, medium, high, or critical")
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

	findings, err := s.ListFindings(ctx, *engagement, store.FindingFilter{
		TaskID:          *task,
		AssetID:         *asset,
		Status:          store.FindingStatus(*status),
		ValidationState: store.ValidationState(*validation),
		Severity:        *severity,
		Limit:           *limit,
		Offset:          *offset,
	})
	if err != nil {
		return err
	}
	if len(findings) == 0 {
		fmt.Println("No findings found")
		return nil
	}
	for _, finding := range findings {
		fmt.Printf("%s  %s  severity=%s  validation=%s  evidence=%d  %s\n",
			finding.ID, finding.Status, finding.Severity,
			finding.ValidationState, len(finding.EvidenceIDs), finding.Title)
	}
	fmt.Println("Findings:", len(findings))
	return nil
}

func validateFindingCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("finding validate", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	id := fs.String("id", "", "Finding ID")
	state := fs.String("state", "", "suspected, validated, rejected, or inconclusive")
	note := fs.String("note", "", "Validation note")
	actor := fs.String("actor", "", "Operator label for audit")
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
		struct{ name, value string }{"state", *state},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	if err := s.UpdateFindingValidation(
		ctx, *actor, *engagement, *id, store.ValidationState(*state), *note, *evidenceDir,
	); err != nil {
		return err
	}
	fmt.Println("Finding validation updated:", *id)
	fmt.Println("Validation:", *state)
	return nil
}

func statusFindingCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("finding status", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	id := fs.String("id", "", "Finding ID")
	status := fs.String("status", "", "candidate, accepted, fixed, or retest_required")
	reason := fs.String("reason", "", "Status reason")
	actor := fs.String("actor", "", "Operator label for audit")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"engagement", *engagement},
		struct{ name, value string }{"id", *id},
		struct{ name, value string }{"status", *status},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	if err := s.UpdateFindingStatus(
		ctx, *actor, *engagement, *id, store.FindingStatus(*status), *reason,
	); err != nil {
		return err
	}
	fmt.Println("Finding status updated:", *id)
	fmt.Println("Status:", *status)
	return nil
}

func findingHistoryCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("finding history", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	id := fs.String("id", "", "Finding ID")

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

	events, err := s.ListFindingHistory(ctx, *engagement, *id)
	if err != nil {
		return err
	}
	if len(events) == 0 {
		fmt.Println("No finding history found")
		return nil
	}
	for _, event := range events {
		fmt.Printf("%d  %s  %s  %s  %s  %s\n",
			event.Sequence, event.CreatedAt, event.Action,
			event.ActorType+":"+event.ActorID, event.Outcome,
			event.DetailsJSON)
	}
	return nil
}

func observationCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "add":
		return addObservationCommand(ctx, args[1:])
	case "list":
		return listObservationsCommand(ctx, args[1:])
	default:
		return usage()
	}
}

func addObservationCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("observation add", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	task := fs.String("task", "", "Task ID")
	asset := fs.String("asset", "", "Asset ID")
	toolInvocation := fs.String("tool-invocation", "", "Tool invocation ID")
	source := fs.String("source", "", "Observation source")
	kind := fs.String("type", "", "Observation type")
	value := fs.String("value", "", "Observation value")
	confidence := fs.Float64("confidence", 1.0, "Confidence from 0.0 to 1.0")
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
		struct{ name, value string }{"source", *source},
		struct{ name, value string }{"type", *kind},
		struct{ name, value string }{"value", *value},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	id, err := s.CreateObservation(ctx, store.CreateObservationInput{
		ActorID:          *actor,
		EngagementID:     *engagement,
		TaskID:           *task,
		AssetID:          *asset,
		ToolInvocationID: *toolInvocation,
		Source:           *source,
		ObservationType:  *kind,
		Value:            *value,
		Confidence:       *confidence,
	})
	if err != nil {
		return err
	}
	fmt.Println("Observation created:", id)
	return nil
}

func listObservationsCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("observation list", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	task := fs.String("task", "", "Task ID")
	asset := fs.String("asset", "", "Asset ID")
	source := fs.String("source", "", "Observation source")
	kind := fs.String("type", "", "Observation type")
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

	records, err := s.ListObservations(ctx, *engagement, store.ObservationFilter{
		TaskID:          *task,
		AssetID:         *asset,
		Source:          *source,
		ObservationType: *kind,
		Limit:           *limit,
		Offset:          *offset,
	})
	if err != nil {
		return err
	}
	if len(records) == 0 {
		fmt.Println("No observations found")
		return nil
	}
	for _, record := range records {
		fmt.Printf("%s  %s/%s  confidence=%.2f  tool=%s  %s\n",
			record.ID, record.Source, record.ObservationType,
			record.Confidence, record.ToolInvocationID, record.ObservedAt)
	}
	fmt.Println("Observations:", len(records))
	return nil
}

func hypothesisCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "create":
		return createHypothesisCommand(ctx, args[1:])
	case "show":
		return showHypothesisCommand(ctx, args[1:])
	case "list":
		return listHypothesesCommand(ctx, args[1:])
	case "link-observation":
		return linkHypothesisObservationCommand(ctx, args[1:])
	case "status":
		return statusHypothesisCommand(ctx, args[1:])
	default:
		return usage()
	}
}

func createHypothesisCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("hypothesis create", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	task := fs.String("task", "", "Task ID")
	asset := fs.String("asset", "", "Asset ID")
	title := fs.String("title", "", "Hypothesis title")
	class := fs.String("class", "", "Vulnerability class")
	description := fs.String("description", "", "Hypothesis description")
	confidence := fs.Float64("confidence", 0.0, "Confidence from 0.0 to 1.0")
	observations := fs.String("observations", "", "Comma-separated observation IDs")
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
		struct{ name, value string }{"title", *title},
		struct{ name, value string }{"class", *class},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}
	observationIDs, err := parseCommaIDs("observations", *observations, false)
	if err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	id, err := s.CreateHypothesis(ctx, store.CreateHypothesisInput{
		ActorID:            *actor,
		EngagementID:       *engagement,
		TaskID:             *task,
		AssetID:            *asset,
		Title:              *title,
		VulnerabilityClass: *class,
		Description:        *description,
		Confidence:         *confidence,
		ObservationIDs:     observationIDs,
	})
	if err != nil {
		return err
	}
	fmt.Println("Hypothesis created:", id)
	fmt.Println("Status: proposed")
	return nil
}

func showHypothesisCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("hypothesis show", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	id := fs.String("id", "", "Hypothesis ID")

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

	record, err := s.GetHypothesis(ctx, *engagement, *id)
	if err != nil {
		return err
	}
	fmt.Println("HYPOTHESIS DETAILS")
	fmt.Println("ID:", record.ID)
	fmt.Println("Engagement:", record.EngagementID)
	fmt.Println("Task:", record.TaskID)
	fmt.Println("Asset:", record.AssetID)
	fmt.Println("Title:", record.Title)
	fmt.Println("Class:", record.VulnerabilityClass)
	fmt.Println("Description:", record.Description)
	fmt.Println("Status:", record.Status)
	fmt.Println("Confidence:", record.Confidence)
	fmt.Println("Created:", record.CreatedAt)
	fmt.Println("Updated:", record.UpdatedAt)
	fmt.Println("Observations:")
	for _, link := range record.Observations {
		fmt.Printf(" - %s (%s)\n", link.ObservationID, link.Relationship)
	}
	return nil
}

func listHypothesesCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("hypothesis list", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	task := fs.String("task", "", "Task ID")
	asset := fs.String("asset", "", "Asset ID")
	status := fs.String("status", "", "Hypothesis status")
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

	records, err := s.ListHypotheses(ctx, *engagement, store.HypothesisFilter{
		TaskID:  *task,
		AssetID: *asset,
		Status:  store.HypothesisStatus(*status),
		Limit:   *limit,
		Offset:  *offset,
	})
	if err != nil {
		return err
	}
	if len(records) == 0 {
		fmt.Println("No hypotheses found")
		return nil
	}
	for _, record := range records {
		fmt.Printf("%s  %s  confidence=%.2f  observations=%d  %s\n",
			record.ID, record.Status, record.Confidence,
			len(record.Observations), record.Title)
	}
	fmt.Println("Hypotheses:", len(records))
	return nil
}

func linkHypothesisObservationCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("hypothesis link-observation", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	id := fs.String("id", "", "Hypothesis ID")
	observation := fs.String("observation", "", "Observation ID")
	relationship := fs.String("relationship", "supports", "supports or contradicts")
	actor := fs.String("actor", "", "Operator label for audit")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"engagement", *engagement},
		struct{ name, value string }{"id", *id},
		struct{ name, value string }{"observation", *observation},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	if err := s.LinkHypothesisObservation(
		ctx, *actor, *engagement, *id, *observation, *relationship,
	); err != nil {
		return err
	}
	fmt.Println("Hypothesis observation linked")
	fmt.Println("Hypothesis:", *id)
	fmt.Println("Observation:", *observation)
	fmt.Println("Relationship:", *relationship)
	return nil
}

func statusHypothesisCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("hypothesis status", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	id := fs.String("id", "", "Hypothesis ID")
	status := fs.String("status", "", "Hypothesis status")
	reason := fs.String("reason", "", "Status reason")
	actor := fs.String("actor", "", "Operator label for audit")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"engagement", *engagement},
		struct{ name, value string }{"id", *id},
		struct{ name, value string }{"status", *status},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	if err := s.UpdateHypothesisStatus(
		ctx, *actor, *engagement, *id, store.HypothesisStatus(*status), *reason,
	); err != nil {
		return err
	}
	fmt.Println("Hypothesis status updated:", *id)
	fmt.Println("Status:", *status)
	return nil
}

func retestCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "record":
		return recordRetestCommand(ctx, args[1:])
	case "list":
		return listRetestsCommand(ctx, args[1:])
	default:
		return usage()
	}
}

func recordRetestCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("retest record", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	finding := fs.String("finding", "", "Finding ID")
	task := fs.String("task", "", "Retest task ID")
	result := fs.String("result", "", "pending, reproduced, not_reproduced, or inconclusive")
	notes := fs.String("notes", "", "Retest notes")
	testedBy := fs.String("tested-by", "", "Tester label")
	findingStatus := fs.String("finding-status", "", "Optional finding status after retest")
	actor := fs.String("actor", "", "Operator label for audit")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"engagement", *engagement},
		struct{ name, value string }{"finding", *finding},
		struct{ name, value string }{"result", *result},
		struct{ name, value string }{"tested-by", *testedBy},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}

	var statusAfter *store.FindingStatus
	if strings.TrimSpace(*findingStatus) != "" {
		value := store.FindingStatus(*findingStatus)
		statusAfter = &value
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	id, err := s.RecordRetest(ctx, store.RecordRetestInput{
		ActorID:            *actor,
		EngagementID:       *engagement,
		FindingID:          *finding,
		TaskID:             *task,
		Result:             *result,
		Notes:              *notes,
		TestedBy:           *testedBy,
		FindingStatusAfter: statusAfter,
	})
	if err != nil {
		return err
	}
	fmt.Println("Retest recorded:", id)
	fmt.Println("Result:", *result)
	return nil
}

func listRetestsCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("retest list", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	finding := fs.String("finding", "", "Finding ID")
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

	records, err := s.ListRetests(ctx, *engagement, store.RetestFilter{
		FindingID: *finding,
		Limit:     *limit,
		Offset:    *offset,
	})
	if err != nil {
		return err
	}
	if len(records) == 0 {
		fmt.Println("No retests found")
		return nil
	}
	for _, record := range records {
		fmt.Printf("%s  finding=%s  result=%s  tested_by=%s  %s\n",
			record.ID, record.FindingID, record.Result,
			record.TestedBy, record.TestedAt)
	}
	fmt.Println("Retests:", len(records))
	return nil
}

func toolCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "show":
		return showToolInvocationCommand(ctx, args[1:])
	case "list":
		return listToolInvocationsCommand(ctx, args[1:])
	default:
		return usage()
	}
}

func showToolInvocationCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tool show", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	id := fs.String("id", "", "Tool invocation ID")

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

	record, err := s.GetToolInvocation(ctx, *engagement, *id)
	if err != nil {
		return err
	}
	fmt.Println("TOOL INVOCATION DETAILS")
	fmt.Println("ID:", record.ID)
	fmt.Println("Engagement:", record.EngagementID)
	fmt.Println("Task:", record.TaskID)
	fmt.Println("Worker run:", record.WorkerRunID)
	fmt.Println("Adapter:", record.Adapter)
	fmt.Println("Tool:", record.ToolName, record.ToolVersion)
	fmt.Println("Action class:", record.ActionClass)
	fmt.Println("Target:", record.Target)
	fmt.Println("Policy:", record.PolicyDecision)
	fmt.Println("Approval:", record.ApprovalID)
	fmt.Println("Execution status:", record.ExecutionStatus)
	fmt.Println("Arguments:", string(record.ArgumentsJSON))
	if record.ExitCode != nil {
		fmt.Println("Exit code:", *record.ExitCode)
	}
	fmt.Println("Result summary:", record.ResultSummary)
	fmt.Println("Error summary:", record.ErrorSummary)
	fmt.Println("Started:", record.StartedAt)
	fmt.Println("Finished:", record.FinishedAt)
	return nil
}

func listToolInvocationsCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tool list", flag.ContinueOnError)
	engagement := fs.String("engagement", "", "Engagement ID")
	task := fs.String("task", "", "Task ID")
	status := fs.String("status", "", "Execution status")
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

	records, err := s.ListToolInvocations(ctx, *engagement, store.ToolInvocationFilter{
		TaskID:          *task,
		ExecutionStatus: *status,
		Limit:           *limit,
		Offset:          *offset,
	})
	if err != nil {
		return err
	}
	if len(records) == 0 {
		fmt.Println("No tool invocations found")
		return nil
	}
	for _, record := range records {
		fmt.Printf("%s  %s  policy=%s  status=%s  tool=%s\n",
			record.ID, record.StartedAt, record.PolicyDecision,
			record.ExecutionStatus, record.ToolName)
	}
	fmt.Println("Tool invocations:", len(records))
	return nil
}
