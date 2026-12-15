//go:build !windows

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"dementia/conn"
	"dementia/control"
	"dementia/device"
	"dementia/dtl"
	"dementia/ephemeral"
	"dementia/ipc"
	"dementia/session"
	"dementia/tun"
	"golang.org/x/sys/unix"
)

const (
	ExitSetupSuccess = 0
	ExitSetupFailed  = 1
)

const (
	ENV_WG_TUN_FD             = "WG_TUN_FD"
	ENV_WG_UAPI_FD            = "WG_UAPI_FD"
	ENV_WG_PROCESS_FOREGROUND = "WG_PROCESS_FOREGROUND"
	ENV_DEMENTIA_CONFIG       = "DEMENTIA_CONFIG"
)

func printUsage() {
	fmt.Printf("Usage: %s [-f/--foreground] INTERFACE-NAME\n", os.Args[0])
}

// dementiaLogLevel maps the config names onto the device logger levels.
// The daemon currently has two output tiers, so "info" equals "error" and
// "all_debug" equals "debug".
func dementiaLogLevel(name string) (int, bool) {
	switch name {
	case "none", "silent":
		return device.LogLevelSilent, true
	case "error", "info":
		return device.LogLevelError, true
	case "debug", "all_debug", "verbose":
		return device.LogLevelVerbose, true
	}
	return 0, false
}

func warning(logLevel int) {
	if logLevel == device.LogLevelSilent {
		return
	}
	switch runtime.GOOS {
	case "linux", "freebsd", "openbsd":
		if os.Getenv(ENV_WG_PROCESS_FOREGROUND) == "1" {
			return
		}
	default:
		return
	}

	fmt.Fprintln(os.Stderr, "┌──────────────────────────────────────────────────────┐")
	fmt.Fprintln(os.Stderr, "│                                                      │")
	fmt.Fprintln(os.Stderr, "│   Running wireguard-go is not required because this  │")
	fmt.Fprintln(os.Stderr, "│   kernel has first class support for WireGuard. For  │")
	fmt.Fprintln(os.Stderr, "│   information on installing the kernel module,       │")
	fmt.Fprintln(os.Stderr, "│   please visit:                                      │")
	fmt.Fprintln(os.Stderr, "│         https://www.wireguard.com/install/           │")
	fmt.Fprintln(os.Stderr, "│                                                      │")
	fmt.Fprintln(os.Stderr, "└──────────────────────────────────────────────────────┘")
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Printf("wireguard-go v%s\n\nUserspace WireGuard daemon for %s-%s.\nInformation available at https://www.wireguard.com.\nCopyright (C) Jason A. Donenfeld <Jason@zx2c4.com>.\n", Version, runtime.GOOS, runtime.GOARCH)
		return
	}

	// The Dementia config also selects the log level; read it before
	// anything can print so "none" really means no output at all.
	var dementiaSecret []byte
	var dementiaCfg dtl.BindConfig
	haveDementiaCfg := false
	if path := os.Getenv(ENV_DEMENTIA_CONFIG); path != "" {
		if secret, cfg, err := dtl.LoadBindConfig(path); err == nil {
			dementiaSecret, dementiaCfg, haveDementiaCfg = secret, cfg, true
		}
	}
	logLevel := func() int {
		if haveDementiaCfg && dementiaCfg.LogLevel != "" {
			if lvl, ok := dementiaLogLevel(dementiaCfg.LogLevel); ok {
				return lvl
			}
		}
		switch os.Getenv("LOG_LEVEL") {
		case "verbose", "debug":
			return device.LogLevelVerbose
		case "error":
			return device.LogLevelError
		case "silent", "none":
			return device.LogLevelSilent
		}
		return device.LogLevelError
	}()

	warning(logLevel)

	var foreground bool
	var interfaceName string
	if len(os.Args) < 2 || len(os.Args) > 3 {
		printUsage()
		return
	}

	switch os.Args[1] {

	case "-f", "--foreground":
		foreground = true
		if len(os.Args) != 3 {
			printUsage()
			return
		}
		interfaceName = os.Args[2]

	default:
		foreground = false
		if len(os.Args) != 2 {
			printUsage()
			return
		}
		interfaceName = os.Args[1]
	}

	if !foreground {
		foreground = os.Getenv(ENV_WG_PROCESS_FOREGROUND) == "1"
	}

	// A process that holds keys must not leave a core dump behind.
	if logLevel != device.LogLevelVerbose {
		_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	}

	// open TUN device (or use supplied fd)

	tdev, err := func() (tun.Device, error) {
		tunFdStr := os.Getenv(ENV_WG_TUN_FD)
		if tunFdStr == "" {
			return tun.CreateTUN(interfaceName, device.DefaultMTU)
		}

		// construct tun device from supplied fd

		fd, err := strconv.ParseUint(tunFdStr, 10, 32)
		if err != nil {
			return nil, err
		}

		err = unix.SetNonblock(int(fd), true)
		if err != nil {
			return nil, err
		}

		file := os.NewFile(uintptr(fd), "")
		return tun.CreateTUNFromFile(file, device.DefaultMTU)
	}()

	if err == nil {
		realInterfaceName, err2 := tdev.Name()
		if err2 == nil {
			interfaceName = realInterfaceName
		}
	}

	logger := device.NewLogger(
		logLevel,
		fmt.Sprintf("(%s) ", interfaceName),
	)

	logger.Verbosef("Starting wireguard-go version %s", Version)

	if err != nil {
		logger.Errorf("Failed to create TUN device: %v", err)
		os.Exit(ExitSetupFailed)
	}

	// open UAPI file (or use supplied fd)

	fileUAPI, err := func() (*os.File, error) {
		uapiFdStr := os.Getenv(ENV_WG_UAPI_FD)
		if uapiFdStr == "" {
			return ipc.UAPIOpen(interfaceName)
		}

		// use supplied fd

		fd, err := strconv.ParseUint(uapiFdStr, 10, 32)
		if err != nil {
			return nil, err
		}

		return os.NewFile(uintptr(fd), ""), nil
	}()
	if err != nil {
		logger.Errorf("UAPI listen error: %v", err)
		os.Exit(ExitSetupFailed)
		return
	}
	// daemonize the process

	if !foreground {
		env := os.Environ()
		env = append(env, fmt.Sprintf("%s=3", ENV_WG_TUN_FD))
		env = append(env, fmt.Sprintf("%s=4", ENV_WG_UAPI_FD))
		env = append(env, fmt.Sprintf("%s=1", ENV_WG_PROCESS_FOREGROUND))
		files := [3]*os.File{}
		if os.Getenv("LOG_LEVEL") != "" && logLevel != device.LogLevelSilent {
			files[0], _ = os.Open(os.DevNull)
			files[1] = os.Stdout
			files[2] = os.Stderr
		} else {
			files[0], _ = os.Open(os.DevNull)
			files[1], _ = os.Open(os.DevNull)
			files[2], _ = os.Open(os.DevNull)
		}
		attr := &os.ProcAttr{
			Files: []*os.File{
				files[0], // stdin
				files[1], // stdout
				files[2], // stderr
				tdev.File(),
				fileUAPI,
			},
			Dir: ".",
			Env: env,
		}

		path, err := os.Executable()
		if err != nil {
			logger.Errorf("Failed to determine executable: %v", err)
			os.Exit(ExitSetupFailed)
		}

		process, err := os.StartProcess(
			path,
			os.Args,
			attr,
		)
		if err != nil {
			logger.Errorf("Failed to daemonize: %v", err)
			os.Exit(ExitSetupFailed)
		}
		process.Release()
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var bind conn.Bind = conn.NewDefaultBind()
	var ephemeralCfg dtl.EphemeralSettings
	if configPath := os.Getenv(ENV_DEMENTIA_CONFIG); configPath != "" {
		secret, cfg := dementiaSecret, dementiaCfg
		if !haveDementiaCfg {
			var err error
			secret, cfg, err = dtl.LoadBindConfig(configPath)
			if err != nil {
				logger.Errorf("Failed to load Dementia config: %v", err)
				os.Exit(ExitSetupFailed)
			}
		}
		db := dtl.NewBind(secret, cfg)
		if off := os.Getenv("DEMENTIA_TEST_VRTC_OFFSET"); off != "" {
			if d, err := time.ParseDuration(off); err == nil {
				db.AddClockDrift(d)
			}
		}
		if cfg.VRTC.Enabled && cfg.VRTC.NTSBootstrap {
			if err := db.BootstrapNTS(); err != nil {
				logger.Errorf("NTS bootstrap failed: %v", err)
			} else if off := db.NTSOffset(); off != 0 {
				logger.Verbosef("NTS bootstrap: server=%s offset=%s", db.NTSServer(), off)
			}
		}
		bind = db
		ephemeralCfg = cfg.Ephemeral
	}

	device := device.NewDevice(tdev, bind, logger)

	logger.Verbosef("Device started")

	errs := make(chan error)
	term := make(chan os.Signal, 1)

	uapi, err := ipc.UAPIListen(interfaceName, fileUAPI)
	if err != nil {
		logger.Errorf("Failed to listen on uapi socket: %v", err)
		os.Exit(ExitSetupFailed)
	}

	go func() {
		for {
			conn, err := uapi.Accept()
			if err != nil {
				errs <- err
				return
			}
			go device.IpcHandle(conn)
		}
	}()

	logger.Verbosef("UAPI listener started")

	// Ephemeral in-RAM sessions: the server hands out temporary keys over the
	// in-tunnel control channel, the client switches its live device to them.
	if ephemeralCfg.Enabled {
		uapiPath := filepath.Join("/var/run/wireguard", interfaceName+".sock")
		switch ephemeralCfg.Role {
		case "server":
			if !ephemeralCfg.Pool.IsValid() || !ephemeralCfg.ControlAddr.IsValid() {
				logger.Errorf("Ephemeral server needs pool_cidr and control_addr")
				break
			}
			manager := ephemeral.NewManager(uapiPath, ephemeralCfg.Pool, ephemeralCfg.MaxTTL)
			defer manager.Close()
			alloc := control.ManagerAllocator{Manager: manager}
			go func() {
				// The TUN address is assigned after the daemon starts, so the
				// control socket may not be bindable yet.
				for {
					srv, err := control.NewServerOnInterface(ephemeralCfg.ControlAddr, interfaceName, alloc)
					if err == nil {
						defer srv.Close()
						if serr := srv.Serve(); serr != nil {
							logger.Errorf("Ephemeral control server stopped: %v", serr)
						}
						return
					}
					select {
					case <-ctx.Done():
						return
					case <-time.After(time.Second):
					}
				}
			}()
		case "client":
			if !ephemeralCfg.ControlAddr.IsValid() {
				logger.Errorf("Ephemeral client needs control_addr")
				break
			}
			go func() {
				err := session.Run(ctx, session.Config{
					ControlAddr: ephemeralCfg.ControlAddr,
					UAPIPath:    uapiPath,
					AddrSetter:  session.IPAddrSetter{Interface: interfaceName},
					Logf:        logger.Verbosef,
				})
				if err != nil {
					logger.Errorf("Ephemeral session failed: %v", err)
				}
			}()
		}
	}

	// wait for program to terminate

	signal.Notify(term, unix.SIGTERM)
	signal.Notify(term, os.Interrupt)

	select {
	case <-term:
	case <-errs:
	case <-device.Wait():
	}

	// clean up

	uapi.Close()
	device.Close()
	if db, ok := bind.(*dtl.Bind); ok {
		db.Wipe()
	}

	logger.Verbosef("Shutting down")
}
