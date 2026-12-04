package hostinger

import (
	"path"
	"reflect"
	"runtime/debug"
	"strings"
)

type UserAgent struct {
	Product  string
	Version  string
	Comments []string
}

func (u *UserAgent) AppendComment(comment string) {
	u.Comments = append(u.Comments, comment)
}

func (u *UserAgent) String() string {
	var buf = u.Product

	if len(u.Version) > 0 {
		buf += "/" + u.Version
	}

	if len(u.Comments) > 0 {
		buf += " (" + strings.Join(u.Comments, "; ") + ")"
	}

	return buf
}

func DefaultUserAgent() string {
	var (
		pkgPath  = reflect.TypeFor[Provider]().PkgPath()
		pkgName  = path.Base(pkgPath)
		pkgOwner = path.Base(path.Dir(pkgPath))
		agent    = UserAgent{Product: pkgName}

		cleanVersion = func(v string) string {
			if v == "" || v == "(devel)" {
				return "dev"
			}
			return strings.TrimPrefix(v, "v")
		}

		isNumeric = func(s string) bool {
			if len(s) == 0 {
				return false
			}
			for i := 0; i < len(s); i++ {
				if s[i] < '0' || s[i] > '9' {
					return false
				}
			}
			return true
		}

		moduleBaseName = func(modPath string) string {
			var base = path.Base(modPath)
			if len(base) >= 2 && base[0] == 'v' && isNumeric(base[1:]) {
				return path.Base(path.Dir(modPath))
			}
			return base
		}
	)

	if pkgOwner != "" && pkgOwner != "." {
		agent.Product = pkgOwner + "-" + agent.Product
	}

	var info, ok = debug.ReadBuildInfo()
	if ok {
		if pkgPath == info.Main.Path {
			if v := cleanVersion(info.Main.Version); v != "" {
				agent.Version = v
			}

			var (
				vcs      string
				revision string
			)

			for _, setting := range info.Settings {
				switch setting.Key {
				case "vcs":
					vcs = setting.Value
				case "vcs.revision":
					if len(setting.Value) > 7 {
						revision = setting.Value[:7]
					} else {
						revision = setting.Value
					}
				}
			}

			if revision != "" {
				if vcs == "" {
					agent.AppendComment(revision)
				} else {
					agent.AppendComment(vcs + "+" + revision)
				}
			}
		} else {
			if info.Main.Path != "" {
				var mainName, mainVersion = moduleBaseName(info.Main.Path), cleanVersion(info.Main.Version)
				if mainVersion != "" && mainVersion != "dev" {
					agent.AppendComment(mainName + "/" + mainVersion)
				} else {
					agent.AppendComment(mainName)
				}
			}

			for _, dependency := range info.Deps {
				var module = dependency
				if nil != module.Replace {
					module = module.Replace
				}

				if dependency.Path == pkgPath {
					if v := cleanVersion(module.Version); v != "" {
						agent.Version = v
					}
				} else if pkgName != "" && moduleBaseName(dependency.Path) == pkgName {
					var wrappedOwner, wrappedName = moduleBaseName(path.Dir(dependency.Path)), pkgName
					if wrappedOwner != "" && wrappedOwner != "." {
						wrappedName = wrappedOwner + "-" + wrappedName
					}
					if v := cleanVersion(module.Version); v != "" {
						agent.AppendComment(wrappedName + "/" + v)
					}
				}
			}
		}
	}

	if pkgPath != "" {
		agent.AppendComment("+https://" + pkgPath)
	}

	return agent.String()
}
