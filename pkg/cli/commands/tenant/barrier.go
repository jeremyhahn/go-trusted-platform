// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package tenant

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	sdktenant "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/tenant"
)

// ---------------------------------------------------------------------------
// Per-Tenant Barrier CLI Commands (added 2026-04-28)
//
// Each tenant has an independent cryptographic barrier auto-initialized on
// CreateTenant and auto-sealed on DeleteTenant. These commands give explicit
// lifecycle control: init / unseal / seal / status.
//
// All commands use the platform SDK and route through the configured protocol
// (REST/gRPC/QUIC/MCP/Unix/embedded) per the user's --context selection.
// ---------------------------------------------------------------------------

// NewBarrierCommand creates the tenant barrier root command grouping the four
// barrier lifecycle subcommands.
func NewBarrierCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "barrier",
		Short: "Per-tenant cryptographic barrier lifecycle",
		Long: `Manage the per-tenant cryptographic barrier.

A tenant with barrier, volume or raft isolation has its own barrier. Creating
the tenant does not initialize it: an operator runs init once, with a
passphrase, before the tenant's data can be read or written. Deleting the tenant
does not seal it either: the barrier must be unsealed when the tenant is
deleted, since IAM removes the tenant's users through it, and a tenant with a
sealed barrier is refused. A prefix-isolated tenant has no per-tenant barrier:
init, unseal and seal are refused for it, and status reports isolation "prefix".

  - init     Initialize a tenant barrier with the operator passphrase (required
             once for every barrier-isolated tenant). The barrier initializes with the
             operator passphrase (prompted, or --passphrase-file); Shamir
             sharing is refused.
  - unseal   Unseal a sealed barrier with the operator passphrase (prompted,
             or --passphrase-file); an empty one is refused.
  - seal     Seal a previously initialized barrier. Subsequent reads/writes
             against the tenant namespace fail until unsealed again.
  - status   Report sealed/initialized state and active strategy metadata.

Examples:
  # Initialize a tenant barrier (deterministic init)
  platformctl tenant barrier init my-tenant
  platformctl tenant barrier init my-tenant --passphrase-file /path/to/passphrase

  # Unseal a sealed tenant barrier with the operator passphrase
  platformctl tenant barrier unseal my-tenant --passphrase-file /path/to/passphrase

  # Seal a tenant barrier
  platformctl tenant barrier seal my-tenant

  # Inspect status as JSON
  platformctl tenant barrier status my-tenant -o json`,
	}

	cmd.AddCommand(newBarrierInitCommand(getFlags))
	cmd.AddCommand(newBarrierUnsealCommand(getFlags))
	cmd.AddCommand(newBarrierSealCommand(getFlags))
	cmd.AddCommand(newBarrierStatusCommand(getFlags))

	return cmd
}

// ---------------------------------------------------------------------------
// init
// ---------------------------------------------------------------------------

func newBarrierInitCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	var threshold, shares int32
	var passphraseFile string

	cmd := &cobra.Command{
		Use:   "init <tenant-name>",
		Short: "Initialize a per-tenant barrier",
		Long: `Initialize a per-tenant cryptographic barrier.

The barrier initializes with the operator passphrase. It is prompted for
without echo, or read from --passphrase-file (a path, or - for stdin); it is
never accepted on the command line. The daemon refuses an empty one and never
stores it, and the init returns no shares. Shamir sharing is not supported:
--threshold and --shares must stay 0 (the default), and the daemon refuses any
other value with InvalidArgument.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pp, err := barrierPassphrase(cmd, passphraseFile)
			if err != nil {
				return err
			}
			return runBarrierInit(getFlags(), args[0], pp, threshold, shares)
		},
	}

	cmd.Flags().StringVar(&passphraseFile, "passphrase-file", "", "read the operator barrier passphrase from this file, or from stdin when \"-\"; without it the passphrase is prompted for without echo")
	cmd.Flags().Int32Var(&threshold, "threshold", 0, "Shamir threshold; must be 0, any other value is refused")
	cmd.Flags().Int32Var(&shares, "shares", 0, "Shamir total shares; must be 0, any other value is refused")

	return cmd
}

func runBarrierInit(flags *cli.CommonFlags, tenantName, passphrase string, threshold, shares int32) error {
	if passphrase == "" {
		return ErrInvalidArguments{Reason: "a barrier passphrase is required"}
	}

	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return err
	}
	defer base.Close()

	tenantClient := sdktenant.NewClientFromGRPC(base.Client().Tenant())
	ctx := context.Background()

	t, err := tenantClient.GetByNameDomain(ctx, tenantName)
	if err != nil {
		return ErrTenantNotFound{Name: tenantName}
	}

	if err := tenantClient.InitTenantBarrierWithPassphrase(ctx, t.ID, passphrase, threshold, shares); err != nil {
		return ErrOperationFailed{Operation: "barrier init", TenantID: t.ID, Err: err}
	}

	printer := base.Printer()

	switch flags.OutputFormat {
	case cli.OutputFormatJSON, cli.OutputFormatYAML:
		return printer.Print(&BarrierInitResponse{
			TenantID:   t.ID,
			TenantName: tenantName,
			Threshold:  threshold,
			Shares:     shares,
			Success:    true,
		})
	case cli.OutputFormatTable:
		printer.PrintSuccess(fmt.Sprintf("Tenant barrier initialized for %s", tenantName))
		return nil
	default:
		return cli.ErrInvalidOutputFormat{Format: string(flags.OutputFormat)}
	}
}

// BarrierInitResponse is the JSON/YAML output of `tenant barrier init`.
type BarrierInitResponse struct {
	TenantID   string `json:"tenant_id" yaml:"tenant_id"`
	TenantName string `json:"tenant_name" yaml:"tenant_name"`
	Threshold  int32  `json:"threshold" yaml:"threshold"`
	Shares     int32  `json:"shares" yaml:"shares"`
	Success    bool   `json:"success" yaml:"success"`
}

// readBarrierPassphrase reads a line from the terminal without echo. Tests replace it to answer the prompt.
var readBarrierPassphrase = term.ReadPassword

// barrierPassphrase returns the operator barrier passphrase from
// passphraseFile (a path, or "-" for stdin) or, when passphraseFile is
// empty, from a no-echo terminal prompt. One trailing "\n" and then one
// trailing "\r" are trimmed. An empty passphrase is refused. Errors name the
// source and the OS error, never the content.
func barrierPassphrase(cmd *cobra.Command, passphraseFile string) (string, error) {
	var (
		raw []byte
		err error
	)
	switch passphraseFile {
	case "":
		fmt.Fprint(cmd.ErrOrStderr(), "Barrier passphrase: ")
		raw, err = readBarrierPassphrase(int(os.Stdin.Fd()))
		fmt.Fprintln(cmd.ErrOrStderr())
		if err != nil {
			return "", ErrInvalidArguments{Reason: fmt.Sprintf("cannot read the barrier passphrase from the terminal (use --passphrase-file for a non-interactive run): %v", err)}
		}
	case "-":
		raw, err = io.ReadAll(cmd.InOrStdin())
		if err != nil {
			return "", ErrInvalidArguments{Reason: fmt.Sprintf("cannot read the barrier passphrase from stdin: %v", err)}
		}
	default:
		raw, err = os.ReadFile(passphraseFile)
		if err != nil {
			return "", ErrInvalidArguments{Reason: fmt.Sprintf("cannot read the barrier passphrase file %q: %v", passphraseFile, err)}
		}
	}
	pp := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if pp == "" {
		return "", ErrInvalidArguments{Reason: "the barrier passphrase is empty"}
	}
	return pp, nil
}

// ---------------------------------------------------------------------------
// unseal
// ---------------------------------------------------------------------------

func newBarrierUnsealCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	var passphraseFile, keyFile, keyHex, keyB64 string

	cmd := &cobra.Command{
		Use:   "unseal <tenant-name>",
		Short: "Unseal a per-tenant barrier",
		Long: `Unseal a per-tenant barrier with the operator passphrase it was
initialized with.

The passphrase is read the same way as for init: prompted for on the terminal
without echo, or read from --passphrase-file (a path, or - for stdin). One
trailing newline is stripped from it. An empty one is refused.

--key-file (a path, or - for stdin) sends the file's exact bytes as the unseal
key, with no newline stripped: the migration path for keys that were passed
with --key-hex or --key-base64.

--key-hex and --key-base64 are deprecated: they still send the decoded key
bytes, so existing automation keeps working, but they put the secret on the
command line and print a deprecation warning. Move scripts to --key-file;
the two flags are retired in a later release, announced in
docs/tenant/cli.md.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			key, legacy, err := legacyUnsealKey(cmd, keyHex, keyB64, keyFile, passphraseFile)
			if err != nil {
				return err
			}
			if !legacy {
				passphrase, err := barrierPassphrase(cmd, passphraseFile)
				if err != nil {
					return err
				}
				key = []byte(passphrase)
			}
			return runBarrierUnseal(getFlags(), args[0], key)
		},
	}

	cmd.Flags().StringVar(&passphraseFile, "passphrase-file", "", "read the operator barrier passphrase from this file, or from stdin when \"-\"; without it the passphrase is prompted for without echo")
	cmd.Flags().StringVar(&keyFile, "key-file", "", "send this file's exact bytes (or stdin's when \"-\") as the unseal key, no newline stripped; replaces --key-hex and --key-base64")
	cmd.Flags().StringVar(&keyHex, "key-hex", "", "Unseal key as hex-encoded bytes (deprecated: use --key-file)")
	cmd.Flags().StringVar(&keyB64, "key-base64", "", "Unseal key as base64-encoded bytes (deprecated: use --key-file)")
	_ = cmd.Flags().MarkDeprecated("key-hex", "write the decoded key bytes to a file and use --key-file; --key-hex is retired in a later release")
	_ = cmd.Flags().MarkDeprecated("key-base64", "write the decoded key bytes to a file and use --key-file; --key-base64 is retired in a later release")

	return cmd
}

// legacyUnsealKey decodes the deprecated --key-hex or --key-base64 flag.
// legacy is false when neither is set, and the passphrase is read as for
// init. Setting both, or either with --passphrase-file, is refused.
func legacyUnsealKey(cmd *cobra.Command, keyHex, keyB64, keyFile, passphraseFile string) (key []byte, legacy bool, err error) {
	set := 0
	for _, v := range []string{keyHex, keyB64, keyFile} {
		if v != "" {
			set++
		}
	}
	if set == 0 {
		return nil, false, nil
	}
	if set > 1 {
		return nil, false, ErrInvalidArguments{Reason: "specify only one of --key-file, --key-hex or --key-base64"}
	}
	if passphraseFile != "" {
		return nil, false, ErrInvalidArguments{Reason: "--passphrase-file cannot be combined with --key-file, --key-hex or --key-base64"}
	}
	switch {
	case keyFile != "":
		// Byte-preserving: the file's exact bytes are the key, as the
		// deprecated flags sent them. No trailing newline is stripped, so a
		// legacy key ending in LF or CR unseals unchanged.
		var raw []byte
		if keyFile == "-" {
			raw, err = io.ReadAll(cmd.InOrStdin())
		} else {
			raw, err = os.ReadFile(keyFile)
		}
		if err != nil {
			return nil, false, ErrInvalidArguments{Reason: fmt.Sprintf("cannot read the unseal key file %q: %v", keyFile, err)}
		}
		if len(raw) == 0 {
			return nil, false, ErrInvalidArguments{Reason: "the unseal key file is empty"}
		}
		return raw, true, nil
	case keyHex != "":
		decoded, derr := hex.DecodeString(strings.TrimPrefix(keyHex, "0x"))
		if derr != nil {
			return nil, false, ErrInvalidArguments{Reason: "invalid --key-hex: not hex-encoded bytes"}
		}
		return decoded, true, nil
	}
	decoded, derr := base64.StdEncoding.DecodeString(keyB64)
	if derr != nil {
		return nil, false, ErrInvalidArguments{Reason: "invalid --key-base64: not base64-encoded bytes"}
	}
	return decoded, true, nil
}

func runBarrierUnseal(flags *cli.CommonFlags, tenantName string, key []byte) error {
	if len(key) == 0 {
		return ErrInvalidArguments{Reason: "the barrier passphrase is empty"}
	}

	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return err
	}
	defer base.Close()

	tenantClient := sdktenant.NewClientFromGRPC(base.Client().Tenant())
	ctx := context.Background()

	t, err := tenantClient.GetByNameDomain(ctx, tenantName)
	if err != nil {
		return ErrTenantNotFound{Name: tenantName}
	}

	if err := tenantClient.UnsealTenantBarrier(ctx, t.ID, key); err != nil {
		return ErrOperationFailed{Operation: "barrier unseal", TenantID: t.ID, Err: err}
	}

	printer := base.Printer()
	switch flags.OutputFormat {
	case cli.OutputFormatJSON, cli.OutputFormatYAML:
		return printer.Print(&BarrierUnsealResponse{
			TenantID:   t.ID,
			TenantName: tenantName,
			Success:    true,
		})
	case cli.OutputFormatTable:
		printer.PrintSuccess(fmt.Sprintf("Tenant barrier unsealed for %s", tenantName))
		return nil
	default:
		return cli.ErrInvalidOutputFormat{Format: string(flags.OutputFormat)}
	}
}

// BarrierUnsealResponse is the JSON/YAML output of `tenant barrier unseal`.
type BarrierUnsealResponse struct {
	TenantID   string `json:"tenant_id" yaml:"tenant_id"`
	TenantName string `json:"tenant_name" yaml:"tenant_name"`
	Success    bool   `json:"success" yaml:"success"`
}

// ---------------------------------------------------------------------------
// seal
// ---------------------------------------------------------------------------

func newBarrierSealCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "seal <tenant-name>",
		Short: "Seal a per-tenant barrier",
		Long: `Seal a previously initialized per-tenant barrier. Subsequent reads
and writes against the tenant namespace fail until unsealed again.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runBarrierSeal(getFlags(), args[0])
		},
	}
	return cmd
}

func runBarrierSeal(flags *cli.CommonFlags, tenantName string) error {
	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return err
	}
	defer base.Close()

	tenantClient := sdktenant.NewClientFromGRPC(base.Client().Tenant())
	ctx := context.Background()

	t, err := tenantClient.GetByNameDomain(ctx, tenantName)
	if err != nil {
		return ErrTenantNotFound{Name: tenantName}
	}

	if err := tenantClient.SealTenantBarrier(ctx, t.ID); err != nil {
		return ErrOperationFailed{Operation: "barrier seal", TenantID: t.ID, Err: err}
	}

	printer := base.Printer()
	switch flags.OutputFormat {
	case cli.OutputFormatJSON, cli.OutputFormatYAML:
		return printer.Print(&BarrierSealResponse{
			TenantID:   t.ID,
			TenantName: tenantName,
			Success:    true,
		})
	case cli.OutputFormatTable:
		printer.PrintSuccess(fmt.Sprintf("Tenant barrier sealed for %s", tenantName))
		return nil
	default:
		return cli.ErrInvalidOutputFormat{Format: string(flags.OutputFormat)}
	}
}

// BarrierSealResponse is the JSON/YAML output of `tenant barrier seal`.
type BarrierSealResponse struct {
	TenantID   string `json:"tenant_id" yaml:"tenant_id"`
	TenantName string `json:"tenant_name" yaml:"tenant_name"`
	Success    bool   `json:"success" yaml:"success"`
}

// ---------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------

func newBarrierStatusCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "status <tenant-name>",
		Short: "Report per-tenant barrier status",
		Long: `Report the current sealed/initialized state and active strategy
metadata for a per-tenant barrier. Uninitialized barriers report sealed=true
and initialized=false rather than erroring. The tenant's isolation is reported
too; a prefix-isolated tenant has no barrier, so its barrier fields do not apply.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runBarrierStatus(getFlags(), args[0])
		},
	}
	return cmd
}

func runBarrierStatus(flags *cli.CommonFlags, tenantName string) error {
	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return err
	}
	defer base.Close()

	tenantClient := sdktenant.NewClientFromGRPC(base.Client().Tenant())
	ctx := context.Background()

	t, err := tenantClient.GetByNameDomain(ctx, tenantName)
	if err != nil {
		return ErrTenantNotFound{Name: tenantName}
	}

	st, err := tenantClient.GetTenantBarrierStatus(ctx, t.ID)
	if err != nil {
		return ErrOperationFailed{Operation: "barrier status", TenantID: t.ID, Err: err}
	}

	resp := barrierStatusResponse(t.ID, tenantName, st)

	printer := base.Printer()
	switch flags.OutputFormat {
	case cli.OutputFormatJSON, cli.OutputFormatYAML:
		return printer.Print(resp)
	case cli.OutputFormatTable:
		printer.PrintInfo(fmt.Sprintf("Tenant:          %s (%s)", tenantName, t.ID))
		if resp.Isolation != "" {
			printer.PrintInfo(fmt.Sprintf("Isolation:       %s", resp.Isolation))
		}
		if resp.Isolation == "prefix" {
			printer.PrintInfo("Barrier:         not applicable (prefix isolation)")
			return nil
		}
		printer.PrintInfo(fmt.Sprintf("Sealed:          %t", resp.Sealed))
		printer.PrintInfo(fmt.Sprintf("Initialized:     %t", resp.Initialized))
		printer.PrintInfo(fmt.Sprintf("Strategy:        %s", resp.Strategy))
		printer.PrintInfo(fmt.Sprintf("Hardware Backed: %t", resp.HardwareBacked))
		return nil
	default:
		return cli.ErrInvalidOutputFormat{Format: string(flags.OutputFormat)}
	}
}

// BarrierStatusResponse is the JSON/YAML output of `tenant barrier status`.
type BarrierStatusResponse struct {
	TenantID       string `json:"tenant_id" yaml:"tenant_id"`
	TenantName     string `json:"tenant_name" yaml:"tenant_name"`
	Isolation      string `json:"isolation,omitempty" yaml:"isolation,omitempty"`
	Sealed         bool   `json:"sealed" yaml:"sealed"`
	Initialized    bool   `json:"initialized" yaml:"initialized"`
	Strategy       string `json:"strategy" yaml:"strategy"`
	HardwareBacked bool   `json:"hardware_backed" yaml:"hardware_backed"`
}

// barrierStatusResponse builds the CLI answer from the server's barrier status,
// carrying the tenant's isolation ("prefix" for a tenant with no barrier).
func barrierStatusResponse(tenantID, name string, st *platformv1.TenantBarrierStatus) *BarrierStatusResponse {
	return &BarrierStatusResponse{
		TenantID:       tenantID,
		TenantName:     name,
		Isolation:      st.GetIsolation(),
		Sealed:         st.GetSealed(),
		Initialized:    st.GetInitialized(),
		Strategy:       st.GetStrategy(),
		HardwareBacked: st.GetHardwareBacked(),
	}
}
