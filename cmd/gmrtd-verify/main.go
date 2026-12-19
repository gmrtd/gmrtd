package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"

	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/document"
	"github.com/gmrtd/gmrtd/htmlreport"
	"github.com/gmrtd/gmrtd/internal/termsafe"
	"github.com/gmrtd/gmrtd/internal/version"
	"github.com/gmrtd/gmrtd/iso7816"
	"github.com/gmrtd/gmrtd/verifier"
	"github.com/pkg/browser"
)

type verifyOptions struct {
	challenge     []byte
	trustedSource bool
}

func cmdParams(args []string) (filePath string, debug bool, opts verifyOptions, err error) {
	fs := flag.NewFlagSet("gmrtd-verify", flag.ContinueOnError)

	fileFlag := fs.String("file", "", "Path to CBOR document file (use - for stdin)")
	debugFlag := fs.Bool("debug", false, "Debug")
	challengeFlag := fs.String("challenge", "", "8-byte AA nonce challenge (hex, e.g. 0102030405060708)")
	trustedSourceFlag := fs.Bool("trusted-source", false, "Treat the evidence as captured by a trusted reader, so CA/PACE-CAM and unbound AA evidence count towards chip authenticity")

	if parseErr := fs.Parse(args); parseErr != nil {
		return "", false, verifyOptions{}, parseErr
	}

	if *fileFlag == "" {
		fs.PrintDefaults()
		return "", false, verifyOptions{}, fmt.Errorf("usage: -file is required")
	}

	var challengeBytes []byte
	if *challengeFlag != "" {
		challengeBytes, err = hex.DecodeString(*challengeFlag)
		if err != nil {
			return "", false, verifyOptions{}, fmt.Errorf("invalid -challenge: %w", err)
		}
		if len(challengeBytes) != 8 {
			return "", false, verifyOptions{}, fmt.Errorf("-challenge must be exactly 8 bytes (16 hex chars), got %d hex chars (%d bytes)", len(*challengeFlag), len(challengeBytes))
		}
	}

	return *fileFlag, *debugFlag, verifyOptions{challenge: challengeBytes, trustedSource: *trustedSourceFlag}, nil
}

func initLogging(debug bool) {
	logLevel := &slog.LevelVar{}
	opts := &slog.HandlerOptions{
		Level: logLevel,
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, opts))
	slog.SetDefault(logger)
	if debug {
		logLevel.Set(slog.LevelDebug.Level())
	}
}

func cscaMasterList() (cms.CertPool, error) {
	pool, err := cms.DefaultMasterList()
	if err != nil {
		return nil, fmt.Errorf("[cscaMasterList] cms.DefaultMasterList error: %w", err)
	}
	return pool, nil
}

func readCborFile(path string) ([]byte, error) {
	input := os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		input = f
	}
	data, err := io.ReadAll(io.LimitReader(input, document.MaxCBORSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > document.MaxCBORSize {
		return nil, document.ErrCBORTooLarge
	}
	return data, nil
}

func verifyDocument(cscaCertPool cms.CertPool, opts verifyOptions, data []byte) (*document.DocumentEx, error) {
	v := verifier.NewVerifier(cscaCertPool)
	if opts.trustedSource {
		v = v.WithTrustedSource()
	}
	if opts.challenge != nil {
		var err error
		v, err = v.WithAAChallenge(opts.challenge)
		if err != nil {
			return nil, err
		}
	}
	return v.Verify(data)
}

type appDeps struct {
	cscaMasterList   func() (cms.CertPool, error)
	readFile         func(path string) ([]byte, error)
	verify           func(cscaCertPool cms.CertPool, opts verifyOptions, data []byte) (*document.DocumentEx, error)
	generateDocument func(*document.DocumentEx, *iso7816.ApduLog) (*bytes.Buffer, error)
	openBrowser      func(io.Reader) error
}

func defaultAppDeps() appDeps {
	return appDeps{
		cscaMasterList:   cscaMasterList,
		readFile:         readCborFile,
		verify:           verifyDocument,
		generateDocument: htmlreport.Generate,
		openBrowser:      browser.OpenReader,
	}
}

func run(args []string) error {
	return runWithDeps(args, defaultAppDeps())
}

func runWithDeps(args []string, deps appDeps) error {
	fmt.Printf("GMRTD:v%s\n\n", version.Version)

	filePath, debug, opts, err := cmdParams(args)
	if err != nil {
		return err
	}

	if !opts.trustedSource && opts.challenge == nil {
		fmt.Println("Warning: evidence source is untrusted and no -challenge was given, so chip authenticity cannot be established offline (see -help).")
	}

	initLogging(debug)

	cscaCertPool, err := deps.cscaMasterList()
	if err != nil {
		slog.Error("cscaMasterList error", "error", err)
		return err
	}

	cborData, err := deps.readFile(filePath)
	if err != nil {
		slog.Error("readFile error", "error", err)
		return err
	}

	documentEx, err := deps.verify(cscaCertPool, opts, cborData)
	if err != nil {
		slog.Error("verify error", "error", err)
		return err
	}

	docByteBuf, err := deps.generateDocument(documentEx, nil)
	if err != nil {
		slog.Error("generateDocument error", "error", err)
		return err
	}

	err = deps.openBrowser(docByteBuf)
	if err != nil {
		slog.Error("browser.OpenReader error", "error", err)
		return err
	}

	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		log.Print(termsafe.Escape(err.Error()))
		os.Exit(1)
	}
}
