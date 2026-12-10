package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
)

func executionCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usage()
	}

	switch args[0] {
	case "status":
		if len(args) != 1 {
			return errors.New("execution status does not accept arguments")
		}
		return executionStatusCommand(ctx)
	case "enable":
		return executionEnabledCommand(ctx, args[1:], true)
	case "disable":
		return executionEnabledCommand(ctx, args[1:], false)
	case "kill":
		return executionKillCommand(ctx, args[1:])
	case "clear-kill-switch":
		return executionClearKillSwitchCommand(ctx, args[1:])
	case "recover-expired":
		return executionRecoverExpiredCommand(ctx, args[1:])
	case "grant-budget":
		return executionGrantBudgetCommand(ctx, args[1:])
	case "revoke-budget":
		return executionRevokeBudgetCommand(ctx, args[1:])
	case "set-budget-cap":
		return executionSetBudgetCapCommand(ctx, args[1:])
	case "budget-status":
		return executionBudgetStatusCommand(ctx, args[1:])
	default:
		return usage()
	}
}

func executionStatusCommand(ctx context.Context) error {
	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	status, err := s.GetExecutionControl(ctx)
	if err != nil {
		return err
	}

	fmt.Println("EXECUTION CONTROL")
	fmt.Println("Execution enabled:", status.ExecutionEnabled)
	fmt.Println("Kill switch active:", status.KillSwitchActive)
	fmt.Println("Kill switch reason:", status.KillSwitchReason)
	fmt.Println("Last updated by:", status.UpdatedBy)
	fmt.Println("Last updated at:", status.UpdatedAt)
	fmt.Println("Worker launch:", "NOT CONFIGURED")
	fmt.Println("Network request budget:", 0)
	return nil
}

func executionEnabledCommand(ctx context.Context, args []string, enabled bool) error {
	fs := flag.NewFlagSet("execution enable/disable", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	actor := fs.String("actor", "", "Operator label for audit")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(struct{ name, value string }{"actor", *actor}); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	if err := s.SetExecutionEnabled(ctx, *actor, enabled); err != nil {
		return err
	}

	if enabled {
		fmt.Println("Execution enabled for database task claims.")
		fmt.Println("Worker launch: NOT CONFIGURED")
		fmt.Println("Network requests: DISABLED (budget 0)")
	} else {
		fmt.Println("Execution disabled. New task claims are blocked.")
		fmt.Println("Existing worker runs are not cancelled by this command.")
	}
	return nil
}

func executionKillCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("execution kill", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	actor := fs.String("actor", "", "Operator label for audit")
	reason := fs.String("reason", "", "Emergency stop reason")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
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

	if err := s.ActivateKillSwitch(ctx, *actor, *reason); err != nil {
		return err
	}

	fmt.Println("KILL SWITCH ACTIVE")
	fmt.Println("New claims: BLOCKED")
	fmt.Println("Active workers: cancellation requested; termination awaits acknowledgement")
	fmt.Println("Execution requires review before the kill switch is cleared.")
	return nil
}

func executionClearKillSwitchCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("execution clear-kill-switch", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	actor := fs.String("actor", "", "Operator label for audit")
	reason := fs.String("reason", "", "Reason for clearing emergency stop")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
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

	if err := s.ClearKillSwitch(ctx, *actor, *reason); err != nil {
		return err
	}

	fmt.Println("Kill switch cleared.")
	fmt.Println("Execution remains DISABLED; enable it separately after review.")
	return nil
}

func executionRecoverExpiredCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("execution recover-expired", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	actor := fs.String("actor", "", "Operator label for audit")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(struct{ name, value string }{"actor", *actor}); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	count, err := s.RecoverExpiredWorkerRuns(ctx, *actor)
	if err != nil {
		return err
	}

	fmt.Println("Expired worker runs recovered:", count)
	fmt.Println("Affected tasks are paused for operator review; automatic retry is disabled.")
	return nil
}

func requestTaskCancellationCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("task request-cancel", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	id := fs.String("id", "", "Running task ID")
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

	if err := s.RequestTaskCancellation(ctx, *actor, *id, *reason); err != nil {
		return err
	}

	fmt.Println("Cancellation requested for task:", *id)
	fmt.Println("Task remains running until its worker acknowledges termination or its lease expires.")
	return nil
}

func parsePositiveIntFlag(name, value string) (int, error) {
	n, err := strconv.Atoi(value)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("--%s must be a positive integer", name)
	}
	return n, nil
}

func parseNonNegativeIntFlag(name, value string) (int, error) {
	n, err := strconv.Atoi(value)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("--%s must be a non-negative integer", name)
	}
	return n, nil
}

func executionGrantBudgetCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("execution grant-budget", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	runID := fs.String("run", "", "Worker run ID")
	budget := fs.String("budget", "", "Number of HTTP requests to grant")
	actor := fs.String("actor", "", "Operator label for audit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	b, err := parsePositiveIntFlag("budget", *budget)
	if err != nil {
		return err
	}
	if err := required(
		struct{ name, value string }{"run", *runID},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	if err := s.GrantWorkerRunBudget(ctx, *actor, *runID, b); err != nil {
		return err
	}

	fmt.Println("Budget granted:")
	fmt.Println("Worker run:", *runID)
	fmt.Println("Granted requests:", b)
	return nil
}

func executionRevokeBudgetCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("execution revoke-budget", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	runID := fs.String("run", "", "Worker run ID")
	reason := fs.String("reason", "", "Reason for revocation")
	actor := fs.String("actor", "", "Operator label for audit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"run", *runID},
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

	if err := s.RevokeWorkerRunBudget(ctx, *actor, *runID, *reason); err != nil {
		return err
	}

	fmt.Println("Budget revoked:")
	fmt.Println("Worker run:", *runID)
	return nil
}

func executionSetBudgetCapCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("execution set-budget-cap", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	engagement := fs.String("engagement", "", "Engagement ID")
	cap := fs.String("cap", "", "Maximum cumulative granted requests")
	actor := fs.String("actor", "", "Operator label for audit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	c, err := parseNonNegativeIntFlag("cap", *cap)
	if err != nil {
		return err
	}
	if err := required(
		struct{ name, value string }{"engagement", *engagement},
		struct{ name, value string }{"actor", *actor},
	); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	if err := s.SetEngagementRequestBudgetCap(ctx, *actor, *engagement, c); err != nil {
		return err
	}

	fmt.Println("Engagement budget cap set:")
	fmt.Println("Engagement:", *engagement)
	fmt.Println("Cap:", c)
	return nil
}

func executionBudgetStatusCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("execution budget-status", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	runID := fs.String("run", "", "Worker run ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if err := required(
		struct{ name, value string }{"run", *runID},
	); err != nil {
		return err
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	defer s.Close()

	status, err := s.GetWorkerRunBudgetStatus(ctx, *runID)
	if err != nil {
		return err
	}

	fmt.Println("WORKER RUN BUDGET STATUS")
	fmt.Println("Worker run:", status.RunID)
	fmt.Println("Engagement:", status.EngagementID)
	fmt.Println("Grant ID:", status.GrantID)
	fmt.Println("Granted requests:", status.GrantedBudget)
	fmt.Println("Effective limit:", status.EffectiveLimit)
	fmt.Println("Requests consumed:", status.RequestsConsumed)
	fmt.Println("Remaining requests:", status.RemainingRequests)
	fmt.Println("Grant status:", status.GrantStatus)
	fmt.Println("Engagement cap:", status.EngagementCap)
	fmt.Println("Cumulative allocation:", status.CumulativeAllocation)
	return nil
}
