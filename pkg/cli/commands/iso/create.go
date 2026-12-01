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

package iso

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	pkgiso "github.com/jeremyhahn/go-trusted-platform/pkg/iso"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// createFlags holds flags for the create command
type createFlags struct {
	alpineVersion         string
	mirror                string
	apkMirror             string
	platformAPKDir        string
	platformctlPath       string
	platformctlStaticPath string
	arch                  string
	platformVersion       string
	platformConfig        string
	platformType          string
	secureBoot            bool
	tpmUnseal             bool
	luks                  bool
	fips                  bool
	fido2                 bool
	overlay               string
	output                string
	keysDir               string
	generateKeys          bool
	keyBackend            string
	force                 bool
	webUI                 string
	configFile            string
	workDir               string
	debug                 bool
	verbose               bool
	preFetch              bool
	overrides             string

	// CA trust configuration
	caBundle       string
	caKeyAlgorithm string

	// Dynamic configuration
	configServer      string
	bootstrapStrategy string
	bootstrapDNS      string
	bootstrapNoiseKey string
	bootstrapSPKIPin  string
}

// createResult is the result `iso create` prints. Its local --output (the
// ISO path) shadows the global format flag, so it prints in the default
// format: table, which renders a struct as YAML.
type createResult struct {
	Success   bool   `json:"success" yaml:"success"`
	OutputISO string `json:"output_iso" yaml:"output_iso"`
	SHA256    string `json:"sha256" yaml:"sha256"`
	SizeBytes int64  `json:"size_bytes" yaml:"size_bytes"`
	Message   string `json:"message" yaml:"message"`
}

// newCreateCommand creates the create subcommand for all-in-one ISO creation
func newCreateCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	flags := &createFlags{}

	cmd := &cobra.Command{
		Use:   "create",
		Short: "All-in-one ISO creation",
		Long: `Create a complete custom platform ISO in one command.

This command performs all steps in sequence:
1. Download Alpine ISO
2. Extract ISO contents
3. Generate Secure Boot keys (if needed)
4. Customize with platform components (platformd, platformctl, ...)
5. Build final bootable ISO

This is equivalent to running download, extract, customize, and build commands
in sequence, but with automatic coordination and sensible defaults.

The ISO carries the platformd the --config file names (platformd-binary), else
the platformd beside platformctl. The output filename defaults to:
  trusted-<os>-<version>-<arch>.iso

Examples:
  # Create ISO with all defaults (uses VERSION file for version)
  platformctl iso create

  # Create ISO with custom work directory
  platformctl iso create --work-dir /tmp/build

  # Create FIPS-enabled ISO
  platformctl iso create --fips

  # Create ISO without Secure Boot
  platformctl iso create --secure-boot=false

  # Create ISO with overrides merged onto a template config
  platformctl iso create --platform-config base.yaml --overrides node-specific.yaml`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCreate(getFlags(), flags, cmd.OutOrStdout())
		},
	}

	// Alpine flags
	cmd.Flags().StringVar(&flags.alpineVersion, "alpine-version", "3.22.2", "Alpine Linux version")
	cmd.Flags().StringVar(&flags.mirror, "mirror", "http://mirror.cs.odu.edu/alpine", "Alpine Linux mirror URL")
	// --apk-mirror is the INSTALL-time APK repository base, distinct from
	// --mirror (the BUILD-time pre-fetch source). It is baked into the
	// kernel cmdline as platform_apk_mirror= so PXE nodes — which have no
	// /media/cdrom — can resolve packages at install time. Empty means the
	// autoinstall repo setup falls back to the public Alpine mirror.
	cmd.Flags().StringVar(&flags.platformAPKDir, "platform-apk-dir", "", "strongSwan builder output (make strongswan-build) whose apks the ISO carries and installs for the overlay's IPsec transport")
	cmd.Flags().StringVar(&flags.platformctlPath, "platformctl-binary", "", "platformctl binary the media installs with (default: this platformctl)")
	cmd.Flags().StringVar(&flags.platformctlStaticPath, "platformctl-static-binary", "", "Static platformctl for Alpine/musl (default: not installed; --platformctl-binary must then be static)")
	cmd.Flags().StringVar(&flags.apkMirror, "apk-mirror", "", "Install-time APK mirror base URL (e.g. http://198.18.6.11:8080); empty falls back to the public Alpine mirror")
	cmd.Flags().StringVar(&flags.arch, "arch", "x86_64", "Architecture (x86_64 or aarch64)")

	// Platform flags
	cmd.Flags().StringVar(&flags.platformVersion, "platform-version", "", "Platform version (from VERSION file if not specified)")
	cmd.Flags().StringVar(&flags.platformConfig, "platform-config", "", "Path to platformd.yaml config file (auto-detected based on platform-type)")
	cmd.Flags().StringVar(&flags.platformType, "platform-type", "server", "Platform type: 'server' or 'client' (determines config file and defaults)")
	cmd.Flags().StringVar(&flags.overrides, "overrides", "", "Path to override config (deep-merged onto --platform-config template)")

	// Security flags
	cmd.Flags().BoolVar(&flags.secureBoot, "secure-boot", true, "Enable Secure Boot support")
	cmd.Flags().BoolVar(&flags.tpmUnseal, "tpm-unseal", true, "Enable TPM auto-unseal")
	cmd.Flags().BoolVar(&flags.luks, "luks", true, "Enable LUKS encryption")
	cmd.Flags().BoolVar(&flags.fips, "fips", false, "Enable FIPS mode")
	cmd.Flags().BoolVar(&flags.fido2, "fido2", false, "Enable FIDO2 security key support (installs libfido2 packages)")

	// Build flags
	cmd.Flags().StringVar(&flags.overlay, "overlay", "", "Overlay directory to include")
	cmd.Flags().StringVar(&flags.output, "output", "", "Output ISO filename (auto-generated if not specified)")
	cmd.Flags().StringVar(&flags.keysDir, "keys-dir", "", "Secure Boot keys directory")
	cmd.Flags().BoolVar(&flags.generateKeys, "generate-keys", true, "Generate Secure Boot keys if they don't exist")
	cmd.Flags().StringVar(&flags.keyBackend, "key-backend", "file", "Secure Boot key backend: file, software, pkcs11, tpm2, awskms, azurekv, gcpkms, vault")
	cmd.Flags().BoolVar(&flags.force, "force", false, "Force rebuild even if files exist")
	cmd.Flags().StringVar(&flags.webUI, "webui", "", "Path to WebUI directory or tarball (public_html or public_html.tar.gz)")

	// Common flags
	cmd.Flags().StringVar(&flags.configFile, "config", "", "Path to ISO build configuration file")
	cmd.Flags().StringVar(&flags.workDir, "work-dir", "work", "Working directory for ISO operations")
	cmd.Flags().BoolVar(&flags.debug, "debug", false, "Enable debug output")
	cmd.Flags().BoolVar(&flags.verbose, "verbose", false, "Enable verbose output")
	cmd.Flags().BoolVar(&flags.preFetch, "pre-fetch", true,
		"Pre-download all packages into the ISO for offline installation. "+
			"Defaults to true so the built ISO is self-sufficient on networks without "+
			"upstream Alpine mirror access (BMC virtual media boot, air-gapped installs, "+
			"PXE installs over the bootstrap subnet). Pass --pre-fetch=false to build a "+
			"smaller ISO that requires the target host to have outbound HTTPS access to "+
			"dl-cdn.alpinelinux.org during install — only safe when the install network "+
			"is known to permit it.")

	// Dynamic configuration flags
	cmd.Flags().StringVar(&flags.configServer, "config-server", "", "Server URL for dynamic config fetch at boot time")
	cmd.Flags().StringVar(&flags.bootstrapStrategy, "bootstrap-strategy", "auto", "Trust bootstrap strategy (dane, noise, spki, auto)")
	cmd.Flags().StringVar(&flags.bootstrapDNS, "bootstrap-dns", "", "DNS server for DANE TLSA lookups")
	cmd.Flags().StringVar(&flags.bootstrapNoiseKey, "bootstrap-noise-key", "", "Noise server public key (hex-encoded)")
	cmd.Flags().StringVar(&flags.bootstrapSPKIPin, "bootstrap-spki-pin", "", "SPKI pin SHA-256 hash for certificate pinning")

	// CA trust flags
	cmd.Flags().StringVar(&flags.caBundle, "ca-bundle", "", "Path to CA bundle PEM file to embed in the ISO for client trust store")
	cmd.Flags().StringVar(&flags.caKeyAlgorithm, "ca-key-algorithm", "", "CA key algorithm filter (e.g., rsa, ecdsa, ed25519); empty = all algorithms")

	return cmd
}

// runCreate executes the all-in-one ISO creation command
func runCreate(commonFlags *cli.CommonFlags, flags *createFlags, out io.Writer) error {
	ctx := context.Background()

	// Setup logger
	logger := getCreateLogger(flags)

	printHeader("Creating Trusted Platform ISO")

	// Validate architecture
	if flags.arch != "x86_64" && flags.arch != "aarch64" {
		return ErrInvalidArchitecture{
			Architecture: flags.arch,
			Valid:        []string{"x86_64", "aarch64"},
		}
	}

	// Validate platform type
	if flags.platformType != "server" && flags.platformType != "client" {
		return ErrInvalidPlatformType{
			PlatformType: flags.platformType,
			Valid:        []string{"server", "client"},
		}
	}

	// Merge overrides onto platform config template if requested
	if err := applyOverrides(flags); err != nil {
		return err
	}

	// Build complete ISO build configuration
	buildConfig, err := buildISOBuildConfig(flags)
	if err != nil {
		return ErrConfigValidationFailed{Reason: err.Error()}
	}

	// Validate configuration
	printInfo("Validating configuration...")
	if err := buildConfig.Validate(); err != nil {
		return ErrConfigValidationFailed{Reason: err.Error()}
	}

	// Find/build platform binaries if not specified
	printInfo("Resolving platform binaries...")
	if err := buildConfig.ResolveBinaries(); err != nil {
		return ErrBuildFailed{Reason: fmt.Sprintf("failed to resolve binaries: %v", err)}
	}

	// Create work directory
	workDirPath, err := buildConfig.ResolveWorkDir()
	if err != nil {
		return ErrBuildFailed{Reason: fmt.Sprintf("failed to create work directory: %v", err)}
	}

	printInfo(fmt.Sprintf("Work directory: %s", workDirPath))
	printInfo(fmt.Sprintf("Alpine version: %s", buildConfig.AlpineVersion))
	printInfo(fmt.Sprintf("Architecture: %s", buildConfig.Architecture))
	printInfo(fmt.Sprintf("Platform type: %s", buildConfig.PlatformType))
	printInfo(fmt.Sprintf("Platformd binary: %s", buildConfig.PlatformdBinary))
	printInfo(fmt.Sprintf("Secure Boot: %v", buildConfig.SecureBoot))
	printInfo(fmt.Sprintf("TPM auto-unseal: %v", buildConfig.TPMAutoUnseal))
	printInfo(fmt.Sprintf("LUKS encryption: %v", buildConfig.LUKSTPMOnly))
	printInfo(fmt.Sprintf("FIPS mode: %v", buildConfig.FIPS))
	printInfo(fmt.Sprintf("FIDO2 support: %v", buildConfig.EnableFIDO2))
	printInfo(fmt.Sprintf("Pre-fetch packages: %v", buildConfig.PreFetch))

	// Step 1: Download Alpine ISO
	printHeader("Step 1/5: Downloading Alpine ISO")
	isoPath, err := downloadAlpineISO(ctx, logger, buildConfig, workDirPath)
	if err != nil {
		return ErrDownloadFailed{Reason: err.Error()}
	}
	printSuccess(fmt.Sprintf("Alpine ISO downloaded: %s", isoPath))

	// Step 2: Extract ISO
	printHeader("Step 2/5: Extracting ISO")
	if err := extractAlpineISO(ctx, logger, buildConfig, isoPath, workDirPath); err != nil {
		return ErrExtractionFailed{Reason: err.Error()}
	}
	printSuccess("ISO extracted successfully")

	// Step 3: Generate Secure Boot keys if needed. The finalized platform
	// config decides: a remote/KMS db signing reference must never run
	// local key generation — its contract is that no local private
	// signing key is needed, or produced (round-16 review).
	decision, err := isoEnsureSecureBootKeys(ctx, logger, buildConfig)
	if err != nil {
		return ErrBuildFailed{Reason: fmt.Sprintf("failed to generate Secure Boot keys: %v", err)}
	}
	switch decision {
	case pkgiso.SecureBootKeysGenerated:
		printHeader("Step 3/5: Generating Secure Boot Keys")
		printInfo(fmt.Sprintf("Generated Secure Boot keys in: %s (backend: %s)", buildConfig.KeysDir, buildConfig.KeyBackend))
		printSuccess("Secure Boot keys generated")
	case pkgiso.SecureBootKeysExisting:
		printHeader("Step 3/5: Secure Boot Keys")
		printInfo(fmt.Sprintf("Secure Boot keys already exist - skipping generation (backend: %s)", buildConfig.KeyBackend))
	case pkgiso.SecureBootKeysRemote:
		printHeader("Step 3/5: Secure Boot Keys")
		printInfo("Remote/KMS signing configured - skipping local key generation")
	case pkgiso.SecureBootKeysNotRequested:
		printHeader("Step 3/5: Secure Boot Keys")
		printInfo("Using existing Secure Boot keys")
	default:
		printHeader("Step 3/5: Secure Boot Keys")
		printInfo("Secure Boot disabled - skipping key generation")
	}

	// Step 4: Customize ISO
	printHeader("Step 4/5: Customizing ISO")
	if err := customizeISO(ctx, logger, buildConfig, workDirPath); err != nil {
		return ErrCustomizationFailed{Reason: err.Error()}
	}
	printSuccess("ISO customization complete")

	// Step 5: Build final ISO
	printHeader("Step 5/5: Building Final ISO")
	outputISO, err := buildFinalISO(ctx, logger, buildConfig, workDirPath)
	if err != nil {
		return ErrBuildFailed{Reason: err.Error()}
	}

	printHeader("ISO Creation Complete")
	printSuccess(fmt.Sprintf("Output ISO: %s", outputISO))

	return printCreateResult(out, commonFlags, outputISO, buildConfig.AlpineVersion)
}

// printCreateResult prints the created ISO's path, SHA-256 and size as the
// verb's result object.
func printCreateResult(out io.Writer, commonFlags *cli.CommonFlags, outputISO, alpineVersion string) error {
	sum, size, err := fileDigest(outputISO)
	if err != nil {
		return err
	}
	return printResult(out, commonFlags, createResult{
		Success:   true,
		OutputISO: outputISO,
		SHA256:    sum,
		SizeBytes: size,
		Message:   "ISO created from Alpine " + alpineVersion,
	})
}

// applyOverrides merges the overrides file onto the platform config template
// and updates flags.platformConfig to point to the merged temp file.
func applyOverrides(flags *createFlags) error {
	if flags.overrides == "" {
		return nil
	}
	if flags.platformConfig == "" {
		return ErrOverridesWithoutTemplate{}
	}

	printInfo("Merging overrides onto template")

	merged, err := config.DeepMergeYAMLFiles(flags.platformConfig, flags.overrides)
	if err != nil {
		return ErrOverridesMergeFailed{Reason: err.Error()}
	}

	tmpFile, err := os.CreateTemp("", "platformd-merged-*.yaml")
	if err != nil {
		return ErrOverridesTempFile{Reason: err.Error()}
	}

	if _, err := tmpFile.Write(merged); err != nil {
		tmpFile.Close()
		os.Remove(tmpFile.Name())
		return ErrOverridesTempFileWrite{Path: tmpFile.Name(), Reason: err.Error()}
	}
	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpFile.Name())
		return ErrOverridesTempFileWrite{Path: tmpFile.Name(), Reason: err.Error()}
	}

	flags.platformConfig = tmpFile.Name()
	return nil
}

// buildISOBuildConfig constructs the ISO build configuration from flags
func buildISOBuildConfig(flags *createFlags) (*pkgiso.ISOBuildConfig, error) {
	config := pkgiso.DefaultISOBuildConfig()

	// Override from flags
	if flags.alpineVersion != "" {
		config.AlpineVersion = flags.alpineVersion
	}
	if flags.mirror != "" {
		config.AlpineMirror = flags.mirror
	}
	if flags.apkMirror != "" {
		config.APKMirror = flags.apkMirror
	}
	if flags.platformAPKDir != "" {
		config.PlatformAPKDir = flags.platformAPKDir
	}
	if flags.arch != "" {
		config.Architecture = flags.arch
	}
	config.PlatformVersion = flags.platformVersion
	if config.PlatformVersion == "" {
		config.PlatformVersion = pkgiso.ReadVersionFile()
	}

	// Set platform type
	config.PlatformType = pkgiso.PlatformType(flags.platformType)

	// Resolve platform config file.
	//
	// Precedence:
	//   1. platform-config-file in the --config build file
	//   2. --platform-config flag (explicit operator choice)
	//   3. single-node default template (reference architecture baseline)
	//      under the PLATFORM_CONFIG_DIR root: $PLATFORM_CONFIG_DIR/templates/
	//      single-node/default.yaml, or the in-tree public templates under
	//      configs/platform when the variable is unset
	//   4. legacy standalone qemu templates (tests / pre-template-system
	//      deployments that still live under configs/platform/standalone/),
	//      only when PLATFORM_CONFIG_DIR is unset
	//
	// The default (3, 4) is resolved after the --config merge, and only when
	// the merged build names no template and no config server: a
	// dynamic-only build (config server, no template) keeps an empty
	// template, and a build that names its own template never needs the
	// default (see resolveDefaultTemplate).
	//
	// When the build needs the default, PLATFORM_CONFIG_DIR is set and its
	// template is missing, the build fails closed
	// (ErrPlatformTemplateMissing) instead of baking the public example
	// values.
	//
	// The single-node default deploys CP + GW on one box per
	// configs/platform/templates/single-node/README.md. It is the
	// preferred default because it is vendor-neutral and produces a
	// working, bootable ISO with no flags required.
	//
	// See docs/installer/iso-building.md §Config Delivery Modes
	// (1. Default baked, 3. Dynamic fetch).
	if flags.platformConfig != "" {
		config.PlatformConfigFile = flags.platformConfig
	}

	if flags.workDir != "" {
		config.WorkDir = flags.workDir
	}
	if flags.keysDir != "" {
		config.KeysDir = flags.keysDir
	}
	if flags.output != "" {
		config.OutputISO = flags.output
	}
	if flags.webUI != "" {
		config.WebUIPath = flags.webUI
	} else {
		// Auto-detect public_html.tar.gz or public_html/ in current directory
		// Prefer tarball first (more reliable, avoids empty directory issues)
		if _, err := os.Stat("public_html.tar.gz"); err == nil {
			config.WebUIPath = "public_html.tar.gz"
		} else if info, err := os.Stat("public_html"); err == nil && info.IsDir() {
			// Verify directory is not empty
			entries, err := os.ReadDir("public_html")
			if err == nil && len(entries) > 0 {
				config.WebUIPath = "public_html"
			}
		}
	}

	// Boolean flags
	config.SecureBoot = flags.secureBoot
	config.GenerateKeys = flags.generateKeys
	config.KeyBackend = flags.keyBackend
	config.TPMAutoUnseal = flags.tpmUnseal
	config.LUKSTPMOnly = flags.luks
	config.FIPS = flags.fips
	config.EnableFIDO2 = flags.fido2
	config.Force = flags.force
	config.Debug = flags.debug
	config.PreFetch = flags.preFetch

	// Dynamic configuration
	if flags.configServer != "" {
		config.ConfigServerURL = flags.configServer
	}
	if flags.bootstrapStrategy != "" && flags.bootstrapStrategy != "auto" {
		config.BootstrapStrategy = flags.bootstrapStrategy
	}
	if flags.bootstrapDNS != "" {
		config.BootstrapDNS = flags.bootstrapDNS
	}
	if flags.bootstrapNoiseKey != "" {
		config.BootstrapNoiseKey = flags.bootstrapNoiseKey
	}
	if flags.bootstrapSPKIPin != "" {
		config.BootstrapSPKIPin = flags.bootstrapSPKIPin
	}
	if flags.caBundle != "" {
		config.CABundlePath = flags.caBundle
	}
	if flags.caKeyAlgorithm != "" {
		config.CAKeyAlgorithm = flags.caKeyAlgorithm
	}

	config, err := mergeConfigFile(config, flags)
	if err != nil {
		return nil, err
	}
	if config.PlatformConfigFile == "" && config.ConfigServerURL == "" {
		if err := resolveDefaultTemplate(config, flags.platformType); err != nil {
			return nil, err
		}
	}

	// Read platform version from VERSION file if not specified
	platformVersion := flags.platformVersion
	if platformVersion == "" {
		if version, err := readVersionFile(); err == nil {
			platformVersion = version
		} else {
			platformVersion = "dev"
		}
	}

	// Generate output ISO name if not specified
	// Format: trusted-$OS_NAME-$TRUSTED_PLATFORM_VERSION-$ARCHITECTURE.iso
	if config.OutputISO == "" {
		osName := "alpine"
		fipsSuffix := ""
		if config.FIPS {
			fipsSuffix = "-fips"
		}
		config.OutputISO = fmt.Sprintf("trusted-%s-%s-%s%s.iso",
			osName, platformVersion, config.Architecture, fipsSuffix)
	}

	return config, nil
}

// resolveDefaultTemplate sets config.PlatformConfigFile to the single-node
// default template under the PLATFORM_CONFIG_DIR root, or, when the variable
// is unset, to the first in-tree template or legacy standalone qemu template
// that exists. buildISOBuildConfig calls it after the --config merge, only
// when the merged build names no template and no config server. With
// PLATFORM_CONFIG_DIR set and its template missing it returns
// ErrPlatformTemplateMissing rather than bake the public example values.
func resolveDefaultTemplate(config *pkgiso.ISOBuildConfig, platformType string) error {
	defaultTemplate := cli.PlatformTemplatePath("single-node", "default.yaml")
	defaultConfigPaths := []string{defaultTemplate}
	_, dirSet := cli.PlatformConfigDir()
	if !dirSet {
		if platformType == "server" {
			defaultConfigPaths = append(defaultConfigPaths,
				"configs/platform/standalone/qemu.server.example.com.yaml",
			)
		} else {
			defaultConfigPaths = append(defaultConfigPaths,
				"configs/platform/standalone/qemu.node0.example.com.yaml",
				"configs/platform/standalone/qemu.client.example.com.yaml",
			)
		}
	}
	for _, p := range defaultConfigPaths {
		if _, err := os.Stat(p); err == nil {
			config.PlatformConfigFile = p
			return nil
		}
	}
	if dirSet {
		return &cli.ErrPlatformTemplateMissing{Path: defaultTemplate}
	}
	return nil
}

// downloadAlpineISO downloads the Alpine Linux ISO
func downloadAlpineISO(ctx context.Context, logger *logging.Logger, config *pkgiso.ISOBuildConfig, workDir string) (string, error) {
	// Build ISOConfig for download
	isoConfig := pkgiso.DefaultISOConfig()
	isoConfig.Version = config.AlpineVersion
	isoConfig.MirrorURL = config.AlpineMirror
	isoConfig.WorkDir = workDir
	isoConfig.VerifyChecksum = true
	isoConfig.ResumeDownload = true
	isoConfig.Debug = config.Debug
	isoConfig.Architecture = config.Architecture

	if err := isoConfig.Validate(); err != nil {
		return "", &WrappedError{Msg: "invalid ISO configuration", Err: err}
	}

	printInfo(fmt.Sprintf("Downloading from: %s", isoConfig.URL))
	printInfo(fmt.Sprintf("Output: %s", isoConfig.ISOPath()))

	// Remove existing files if force flag is set
	if config.Force {
		removeExistingISOFiles(isoConfig)
	}

	if err := isoDownload(ctx, isoConfig); err != nil {
		return "", err
	}

	return isoConfig.ISOPath(), nil
}

// extractAlpineISO extracts the ISO contents
func extractAlpineISO(ctx context.Context, logger *logging.Logger, config *pkgiso.ISOBuildConfig, isoPath, workDir string) error {
	// Build ISOConfig for extraction
	isoConfig := &pkgiso.ISOConfig{
		Version:      config.AlpineVersion,
		MirrorURL:    config.AlpineMirror,
		Architecture: config.Architecture,
		WorkDir:      workDir,
		ISODir:       filepath.Join(workDir, "iso"),
		Debug:        config.Debug,
	}

	// Set the ISO path manually since we already have it
	isoConfig.ISO = filepath.Base(isoPath)

	if err := isoConfig.Validate(); err != nil {
		return &WrappedError{Msg: "invalid ISO configuration", Err: err}
	}

	printInfo(fmt.Sprintf("Extracting to: %s", isoConfig.ISODir))

	if err := isoExtract(ctx, isoConfig); err != nil {
		return err
	}

	return nil
}

// shouldGenerateSecureBootKeys reports whether the orchestration's key
// generation step may run: only for Secure Boot builds whose finalized
// platform config does NOT carry a remote/KMS db signing reference. With
// no platform config file, the security override injects the media-staged
// default during customization, so generation is required.
func customizeISO(ctx context.Context, logger *logging.Logger, config *pkgiso.ISOBuildConfig, workDir string) error {

	printInfo("Integrating platform components...")

	if err := isoCustomize(ctx, pkgiso.NewPlatformISOConfig(config, workDir), logger); err != nil {
		return err
	}

	return nil
}

// buildFinalISO builds the final bootable ISO
func buildFinalISO(ctx context.Context, logger *logging.Logger, config *pkgiso.ISOBuildConfig, workDir string) (string, error) {
	printInfo(fmt.Sprintf("Building ISO: %s", config.OutputISO))
	printInfo(fmt.Sprintf("Volume label: %s", config.OutputLabel))

	// Convert to ISOConfig for BuildISO
	isoConfig := &pkgiso.ISOConfig{
		ISODir:    filepath.Join(workDir, "iso"),
		OutputISO: config.OutputISO,
		VolumeID:  config.OutputLabel,
		KeysDir:   config.KeysDir,
		Debug:     config.Debug,
	}

	if err := isoBuild(ctx, logger, isoConfig); err != nil {
		return "", err
	}

	return config.OutputISO, nil
}

// getCreateLogger creates a logger with appropriate log level
func getCreateLogger(flags *createFlags) *logging.Logger {
	return newVerbLogger(flags.debug)
}

// mergeConfigs merges two configurations, with override taking precedence
// mergeConfigFile merges the --config file, when one is given, under the
// flag-built configuration, then names the platformctl binaries. Naming them
// after the merge keeps them whichever way the configuration arrived: the
// flags win, then the config file, then the running platformctl.
func mergeConfigFile(config *pkgiso.ISOBuildConfig, flags *createFlags) (*pkgiso.ISOBuildConfig, error) {
	if flags.configFile != "" {
		loadedConfig, err := pkgiso.LoadISOBuildConfig(flags.configFile)
		if err != nil {
			return nil, &WrappedError{Msg: "failed to load config file", Err: err}
		}
		config = mergeConfigs(loadedConfig, config)
	}
	if config.PlatformdBinary == "" {
		platformdPath, err := siblingPlatformdBinary()
		if err != nil {
			return nil, err
		}
		config.PlatformdBinary = platformdPath
	}
	if err := namePlatformctlBinaries(config, flags.platformctlPath, flags.platformctlStaticPath); err != nil {
		return nil, err
	}
	return config, nil
}

func mergeConfigs(base, override *pkgiso.ISOBuildConfig) *pkgiso.ISOBuildConfig {
	result := *base

	// Override only non-default values
	if override.AlpineVersion != "" && override.AlpineVersion != "3.22.2" {
		result.AlpineVersion = override.AlpineVersion
	}
	if override.AlpineMirror != "" && override.AlpineMirror != "https://dl-cdn.alpinelinux.org/alpine" {
		result.AlpineMirror = override.AlpineMirror
	}
	if override.Architecture != "" && override.Architecture != "x86_64" {
		result.Architecture = override.Architecture
	}
	if override.OutputISO != "" {
		result.OutputISO = override.OutputISO
	}
	if override.OutputLabel != "" {
		result.OutputLabel = override.OutputLabel
	}
	if override.WorkDir != "" && override.WorkDir != "work" {
		result.WorkDir = override.WorkDir
	}
	// PlatformConfigFile keeps the config file's value; when the file names
	// none, the explicit --platform-config applies. The PLATFORM_CONFIG_DIR
	// default is resolved after the merge (resolveDefaultTemplate).
	if result.PlatformConfigFile == "" {
		result.PlatformConfigFile = override.PlatformConfigFile
	}
	// PlatformdBinary keeps the config file's value; mergeConfigFile falls
	// back to the platformd beside platformctl when the file names none.
	if override.KeysDir != "" {
		result.KeysDir = override.KeysDir
	}
	if override.PlatformAPKDir != "" {
		result.PlatformAPKDir = override.PlatformAPKDir
	}

	// Dynamic-configuration flags win over the config file's values; an
	// unset flag keeps the file's value.
	if override.ConfigServerURL != "" {
		result.ConfigServerURL = override.ConfigServerURL
	}
	if override.BootstrapStrategy != "" {
		result.BootstrapStrategy = override.BootstrapStrategy
	}
	if override.BootstrapDNS != "" {
		result.BootstrapDNS = override.BootstrapDNS
	}
	if override.BootstrapNoiseKey != "" {
		result.BootstrapNoiseKey = override.BootstrapNoiseKey
	}
	if override.BootstrapSPKIPin != "" {
		result.BootstrapSPKIPin = override.BootstrapSPKIPin
	}
	if override.CABundlePath != "" {
		result.CABundlePath = override.CABundlePath
	}
	if override.CAKeyAlgorithm != "" {
		result.CAKeyAlgorithm = override.CAKeyAlgorithm
	}

	// Always override boolean flags
	result.SecureBoot = override.SecureBoot
	result.GenerateKeys = override.GenerateKeys
	result.TPMAutoUnseal = override.TPMAutoUnseal
	result.LUKSTPMOnly = override.LUKSTPMOnly
	result.FIPS = override.FIPS
	result.EnableFIDO2 = override.EnableFIDO2
	result.Force = override.Force
	result.Debug = override.Debug

	return &result
}

// readVersionFile reads the VERSION file
func readVersionFile() (string, error) {
	versionFile := "VERSION"
	if _, err := os.Stat(versionFile); os.IsNotExist(err) {
		// Try parent directory
		versionFile = "../VERSION"
		if _, err := os.Stat(versionFile); os.IsNotExist(err) {
			return "", &MessageError{Msg: "VERSION file not found"}
		}
	}

	data, err := os.ReadFile(versionFile)
	if err != nil {
		return "", err
	}

	version := string(data)
	// Trim whitespace
	version = strings.TrimSpace(version)

	return version, nil
}

// calculateFileSHA256 calculates the SHA256 hash of a file
func calculateFileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", &WrappedError{Msg: "failed to open file", Err: err}
	}
	defer file.Close()

	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", &WrappedError{Msg: "failed to hash file", Err: err}
	}

	return hex.EncodeToString(hash.Sum(nil)), nil
}

// removeExistingISOFiles removes existing ISO and related files
func removeExistingISOFiles(cfg *pkgiso.ISOConfig) {
	files := []string{
		cfg.ISOPath(),
		cfg.ChecksumPath(),
		cfg.VerifiedMarkerPath(),
		cfg.TempPath(),
	}

	for _, file := range files {
		_ = removeFileIfExists(file)
	}
}
