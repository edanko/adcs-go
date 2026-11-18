package adcs

import (
	"runtime/debug"
	"strings"
	"testing"
)

// withVersion runs fn with Version set to value and restores it afterwards.
//
// The tests that use it must not run in parallel: Version is package state.
func withVersion(t *testing.T, value string, fn func()) {
	t.Helper()

	original := Version

	t.Cleanup(func() { Version = original })

	Version = value
	fn()
}

func TestLibraryVersion(t *testing.T) {
	tests := map[string]struct {
		override string
		want     string
	}{
		"empty falls back": {override: "", want: fallbackVersion},
		"explicit":         {override: "v1.2.3", want: "v1.2.3"},
		"whitespace only":  {override: "   ", want: fallbackVersion},
		"trimmed":          {override: "  v9.9.9  ", want: "v9.9.9"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			withVersion(t, test.override, func() {
				if got := libraryVersion(); got != test.want {
					t.Errorf("libraryVersion() = %q, want %q", got, test.want)
				}
			})
		})
	}
}

func TestDefaultUserAgent(t *testing.T) {
	withVersion(t, "v1.2.3", func() {
		if got, want := defaultUserAgent(), "adcs/v1.2.3"; got != want {
			t.Errorf("defaultUserAgent() = %q, want %q", got, want)
		}
	})
}

func TestBuildInfo(t *testing.T) {
	// A test binary always carries build information, so this only checks that
	// the accessor returns it rather than panicking.
	if info := buildInfo(); info == nil {
		t.Fatal("buildInfo() = nil, want the build information of the test binary")
	}
}

func TestVersionFromBuildInfo(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		info *debug.BuildInfo
		want string
	}{
		"nil info": {
			info: nil,
			want: "",
		},
		"main module": {
			info: &debug.BuildInfo{Main: debug.Module{
				Path:    modulePath,
				Version: "v1.0.0",
			}},
			want: "v1.0.0",
		},
		"main module without a release version": {
			info: &debug.BuildInfo{
				Main: debug.Module{Path: modulePath, Version: "(devel)"},
				Deps: []*debug.Module{
					{Path: modulePath, Version: "v0.4.0"},
				},
			},
			want: "v0.4.0",
		},
		"dependency": {
			info: &debug.BuildInfo{
				Main: debug.Module{Path: "example.com/program", Version: "v1.0.0"},
				Deps: []*debug.Module{
					{Path: "golang.org/x/net", Version: "v0.1.0"},
					{Path: modulePath, Version: "v0.5.0"},
				},
			},
			want: "v0.5.0",
		},
		"dependency replaced": {
			info: &debug.BuildInfo{
				Main: debug.Module{Path: "example.com/program"},
				Deps: []*debug.Module{
					{
						Path:    modulePath,
						Version: "v0.0.0-00010101000000-000000000000",
						Replace: &debug.Module{Path: "../adcs", Version: "v0.6.0"},
					},
				},
			},
			want: "v0.6.0",
		},
		"dependency replaced locally": {
			info: &debug.BuildInfo{
				Main: debug.Module{Path: "example.com/program"},
				Deps: []*debug.Module{
					{
						Path:    modulePath,
						Replace: &debug.Module{Path: "../adcs"},
					},
				},
			},
			want: "",
		},
		"not imported": {
			info: &debug.BuildInfo{
				Main: debug.Module{Path: "example.com/program", Version: "v1.0.0"},
				Deps: []*debug.Module{{Path: "golang.org/x/net", Version: "v0.1.0"}},
			},
			want: "",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := versionFromBuildInfo(test.info); got != test.want {
				t.Errorf("versionFromBuildInfo() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestModuleVersion(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		module debug.Module
		want   string
	}{
		"release":           {module: debug.Module{Version: "v1.2.3"}, want: "v1.2.3"},
		"devel":             {module: debug.Module{Version: "(devel)"}, want: ""},
		"empty":             {module: debug.Module{}, want: ""},
		"replaced":          {module: debug.Module{Version: "v0.0.0", Replace: &debug.Module{Version: "v2.0.0"}}, want: "v2.0.0"},
		"replaced by local": {module: debug.Module{Version: "v0.0.0", Replace: &debug.Module{}}, want: ""},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := moduleVersion(test.module); got != test.want {
				t.Errorf("moduleVersion() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestDefaultUserAgentHasNoSpaces(t *testing.T) {
	t.Parallel()

	// A User-Agent value must stay a single token: a stray space would split it
	// into two header values.
	if strings.ContainsAny(defaultUserAgent(), " \t\r\n") {
		t.Errorf("defaultUserAgent() = %q, want no white space", defaultUserAgent())
	}
}
