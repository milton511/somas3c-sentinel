package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
)

func activateEngagement(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("engagement activate", flag.ContinueOnError)
	id := fs.String("id", "", "Engagement ID")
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

	if err := s.ActivateEngagement(ctx, *actor, *id); err != nil {
		return err
	}
	fmt.Println("Engagement activated:", *id)
	return nil
}
