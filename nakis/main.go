package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/n-yarvex/nakis/internal/config"
	"github.com/n-yarvex/nakis/internal/link"
	"github.com/n-yarvex/nakis/internal/paw"
	"github.com/n-yarvex/nakis/internal/runtime"
	"github.com/n-yarvex/nakis/internal/secure"
)

var version = "dev"

const usage = `nakis (version %s)

usage:
  nakis client -c client.json [-v]     run the local SOCKS5 client
  nakis client -l LINK [-listen ADDR]  run the client straight from a nakis:// link
  nakis server -c server.json [-v]     run the tunnel server
  nakis cert   -name HOST [-out DIR]   make a self-signed certificate and print its pin
  nakis ech    -public-name HOST [-out DIR]  make an ECH key pair and print config snippets
  nakis key    [-out FILE]             make a pre-shared key and print config snippets
  nakis link   -c client.json [-name N]      turn a client config into a nakis:// link
  nakis link   -s server.json -host H [-nopin] [-name N]  make a share link for a server
  nakis link   -d LINK                       decode a link into client.json
  nakis sub    FILE|URL [-n INDEX]           list nodes or print one as client.json
  nakis version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "client":
		beClient(os.Args[2:])
	case "server":
		beServer(os.Args[2:])
	case "cert":
		makeCert(os.Args[2:])
	case "ech":
		makeECH(os.Args[2:])
	case "key":
		makeKey(os.Args[2:])
	case "link":
		makeLink(os.Args[2:])
	case "sub":
		makeSub(os.Args[2:])
	case "version", "-version", "--version":
		fmt.Println(version)
	default:
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(2)
	}
}

func prep(name string, args []string, fallback string, extra func(*flag.FlagSet)) (string, *slog.Logger, *slog.LevelVar, bool, context.Context, context.CancelFunc) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	path := fs.String("c", fallback, "path to json config file")
	verbose := fs.Bool("v", false, "verbose logging")
	if extra != nil {
		extra(fs)
	}
	_ = fs.Parse(args)
	level := new(slog.LevelVar)
	if *verbose {
		level.Set(slog.LevelDebug)
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(logger)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	return *path, logger, level, *verbose, ctx, stop
}

func oops(logger *slog.Logger, msg string, err error) {
	logger.Error(msg, "err", err)
	os.Exit(1)
}

func purr(lv *slog.LevelVar, forced bool, name string) {
	if forced {
		return
	}
	if l, err := config.ReadLevel(name); err == nil {
		lv.Set(l)
	}
}

func beClient(args []string) {
	var linkText, listen *string
	path, logger, level, forced, ctx, stop := prep("client", args, "/etc/nakis/client.json", func(fs *flag.FlagSet) {
		linkText = fs.String("l", "", "nakis:// link to use instead of a config file")
		listen = fs.String("listen", "", "listen address when using -l")
	})
	defer stop()
	var cfg config.Client
	var err error
	if *linkText != "" {
		var node link.Bud
		if node, err = link.ReadLink(*linkText); err != nil {
			oops(logger, "リンクを読めなかったよ", err)
		}
		cfg = node.Config
		if *listen != "" {
			cfg.Listen = config.MendListen(*listen)
			if err := cfg.Tidy(); err != nil {
				oops(logger, "listen の指定を読めなかったよ", err)
			}
		}
	} else if cfg, err = config.ReadClient(path); err != nil {
		oops(logger, "クライアント設定を読めなかったよ", err)
	}
	purr(level, forced, cfg.LogLevel)
	k, err := runtime.Hatch(cfg, logger)
	if err != nil {
		oops(logger, "クライアントの準備に失敗したよ", err)
	}
	k.Start()
	serveErr := k.ServeSOCKS5(ctx, cfg.Listen)
	if serveErr != nil {
		logger.Error("クライアントが小石につまずいて止まったよ", "err", serveErr)
	}
	k.Shutdown(5 * time.Second)
	if serveErr != nil {
		os.Exit(1)
	}
	logger.Info("にゃ～クライアントお仕事終わり、また明日ね")
}

func beServer(args []string) {
	path, logger, level, forced, ctx, stop := prep("server", args, "/etc/nakis/server.json", nil)
	defer stop()
	cfg, err := config.ReadServer(path)
	if err != nil {
		oops(logger, "サーバー設定を読めなかったよ", err)
	}
	purr(level, forced, cfg.LogLevel)
	l, err := runtime.Burrow(cfg, logger)
	if err != nil {
		oops(logger, "サーバーの準備に失敗したよ", err)
	}
	serveErr := l.ListenAndServe(ctx)
	if serveErr != nil {
		logger.Error("サーバーが小石につまずいて止まったよ", "err", serveErr)
		os.Exit(1)
	}
	logger.Info("にゃんこ屋サーバーお仕事おわり、お疲れさま")
}

func makeCert(args []string) {
	fs := flag.NewFlagSet("cert", flag.ExitOnError)
	name := fs.String("name", "", "host name or IP the client will connect to (comma separated)")
	out := fs.String("out", ".", "directory for cert.pem and key.pem")
	_ = fs.Parse(args)
	if *name == "" {
		fmt.Fprintln(os.Stderr, "cert: -name is required")
		os.Exit(2)
	}
	var names []string
	for _, n := range strings.Split(*name, ",") {
		if n = strings.TrimSpace(n); n != "" {
			names = append(names, n)
		}
	}
	certPEM, keyPEM, pin, err := secure.HatchCert(names...)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cert:", err)
		os.Exit(1)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "cert:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(filepath.Join(*out, "cert.pem"), certPEM, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "cert:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(filepath.Join(*out, "key.pem"), keyPEM, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "cert:", err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s and %s\n\nserver.json:\n  \"tls_cert\": %q,\n  \"tls_key\": %q\n\nclient.json:\n  \"tls_pins\": [%q]\n",
		filepath.Join(*out, "cert.pem"), filepath.Join(*out, "key.pem"),
		filepath.Join(*out, "cert.pem"), filepath.Join(*out, "key.pem"), pin)
}

func makeECH(args []string) {
	fs := flag.NewFlagSet("ech", flag.ExitOnError)
	public := fs.String("public-name", "", "outer SNI that on-path observers will see")
	id := fs.Int("id", 1, "ECH config id (0-255)")
	out := fs.String("out", "", "write ech_keys.json and ech_config.txt into this directory instead of printing")
	_ = fs.Parse(args)
	if *id < 0 || *id > 255 {
		fmt.Fprintln(os.Stderr, "ech: -id must be 0..255")
		os.Exit(2)
	}
	if *public == "" {
		fmt.Fprintln(os.Stderr, "ech: -public-name is required")
		os.Exit(2)
	}
	kit, err := secure.HatchECH(*public, byte(*id))
	if err != nil {
		fmt.Fprintln(os.Stderr, "ech:", err)
		os.Exit(1)
	}
	if *out != "" {
		keys, _ := json.Marshal([]config.ECH{{Config: kit.Config, Key: kit.PrivateKey, Retry: true}})
		if err := os.MkdirAll(*out, 0o755); err != nil {
			fmt.Fprintln(os.Stderr, "ech:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(filepath.Join(*out, "ech_keys.json"), keys, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "ech:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(filepath.Join(*out, "ech_config.txt"), []byte(kit.ConfigList+"\n"), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "ech:", err)
			os.Exit(1)
		}
		return
	}
	server, _ := json.MarshalIndent([]config.ECH{{Config: kit.Config, Key: kit.PrivateKey, Retry: true}}, "  ", "  ")
	fmt.Printf("server.json:\n  \"ech_keys\": %s\n\nclient.json:\n  \"ech_config\": %q\n", server, kit.ConfigList)
}

func makeKey(args []string) {
	fs := flag.NewFlagSet("key", flag.ExitOnError)
	out := fs.String("out", "", "write the base64 key to this file instead of printing snippets")
	_ = fs.Parse(args)
	var k paw.Key
	for {
		var err error
		if k, err = paw.Hatch(); err == nil {
			break
		}
		fmt.Fprintln(os.Stderr, "key:", err)
		os.Exit(1)
	}
	text := k.String()
	if *out != "" {
		if err := os.WriteFile(*out, []byte(text+"\n"), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "key:", err)
			os.Exit(1)
		}
		return
	}
	fmt.Printf("server.json:\n  \"key\": %q\n\nclient.json:\n  \"key\": %q\n", text, text)
}

func makeLink(args []string) {
	fs := flag.NewFlagSet("link", flag.ExitOnError)
	cpath := fs.String("c", "", "client.json to encode")
	spath := fs.String("s", "", "server.json to make a share link from")
	host := fs.String("host", "", "address clients should connect to (with -s)")
	sni := fs.String("sni", "", "server name for TLS (with -s; default: host when it is a name)")
	nopin := fs.Bool("nopin", false, "leave the certificate pin out")
	port := fs.Int("port", 0, "public port when it differs from the listen port")
	name := fs.String("name", "", "node name shown in the client")
	dec := fs.String("d", "", "link to decode")
	_ = fs.Parse(args)
	fail := func(err error) {
		fmt.Fprintln(os.Stderr, "link:", err)
		os.Exit(1)
	}
	switch {
	case *dec != "":
		node, err := link.ReadLink(*dec)
		if err != nil {
			fail(err)
		}
		printClientJSON(node)
	case *spath != "":
		if *host == "" {
			fail(errors.New("-host is required with -s"))
		}
		sc, err := config.ReadServer(*spath)
		if err != nil {
			fail(err)
		}
		serverName := *sni
		if serverName == "" && net.ParseIP(*host) == nil {
			serverName = *host
		}
		cc, err := link.MakeBud(sc, *host, serverName, *port)
		if err != nil {
			fail(err)
		}
		if *nopin {
			cc.TLSPins = nil
			if err := cc.Tidy(); err != nil {
				fail(err)
			}
		}
		out, err := link.MakeLink(cc, *name)
		if err != nil {
			fail(err)
		}
		fmt.Println(out)
	case *cpath != "":
		cc, err := config.ReadClient(*cpath)
		if err != nil {
			fail(err)
		}
		out, err := link.MakeLink(cc, *name)
		if err != nil {
			fail(err)
		}
		fmt.Println(out)
	default:
		fail(errors.New("give one of -c, -s or -d"))
	}
}

func printClientJSON(n link.Bud) {
	out, _ := json.MarshalIndent(n.Config, "", "  ")
	fmt.Println(string(out))
}

func foldArgs(args []string) []string {
	var marks, rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-n" || a == "--n" {
			marks = append(marks, a)
			if i+1 < len(args) {
				i++
				marks = append(marks, args[i])
			}
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			marks = append(marks, a)
			continue
		}
		rest = append(rest, a)
	}
	return append(marks, rest...)
}

func makeSub(args []string) {
	fs := flag.NewFlagSet("sub", flag.ExitOnError)
	index := fs.Int("n", 0, "print node number N (1-based) as client.json")
	_ = fs.Parse(foldArgs(args))
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "sub: give a file path or an http(s) URL")
		os.Exit(2)
	}
	src := fs.Arg(0)
	var body []byte
	var err error
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		hc := http.Client{Timeout: 20 * time.Second}
		var resp *http.Response
		if resp, err = hc.Get(src); err == nil {
			defer resp.Body.Close()
			if resp.StatusCode != 200 {
				err = fmt.Errorf("server answered %s", resp.Status)
			} else {
				body, err = io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			}
		}
	} else {
		body, err = os.ReadFile(src)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sub:", err)
		os.Exit(1)
	}
	nodes, errs := link.ReadSub(body)
	for _, e := range errs {
		fmt.Fprintln(os.Stderr, "sub: skipped:", e)
	}
	if len(nodes) == 0 {
		fmt.Fprintln(os.Stderr, "sub: no usable nodes")
		os.Exit(1)
	}
	if *index > 0 {
		if *index > len(nodes) {
			fmt.Fprintf(os.Stderr, "sub: only %d nodes\n", len(nodes))
			os.Exit(1)
		}
		printClientJSON(nodes[*index-1])
		return
	}
	for i, n := range nodes {
		fmt.Printf("%d\t%s\t%s\n", i+1, n.Name, n.Config.Server)
	}
}
