package backendtest

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/kiliant/go-smtp"
	"github.com/kiliant/go-smtp/smtpserver"
	"github.com/kiliant/go-smtp/smtpserver/memory"
)

func TestCheckPassesMemoryInBothModes(t *testing.T) {
	for _, mode := range []smtpserver.Mode{smtpserver.ModeSMTP, smtpserver.ModeLMTP} {
		sink := memory.New(nil)
		if problems := check(context.Background(), sink.Backend(), normalizedOptions(&Options{Mode: mode})); len(problems) != 0 {
			t.Fatalf("mode %s problems: %v", mode, problems)
		}
	}
}

func TestCheckFailsAgainstEachBrokenContractItChecks(t *testing.T) {
	tests := []struct {
		name string
		make func() *smtpserver.Backend
		want string
	}{
		{name: "missing NewSession", make: func() *smtpserver.Backend { return &smtpserver.Backend{} }, want: "NewSession"},
		{name: "nil Session", make: func() *smtpserver.Backend {
			return &smtpserver.Backend{NewSession: func(context.Context, *smtpserver.ConnInfo, *smtpserver.NewSessionOptions) (*smtpserver.Session, error) {
				return nil, nil
			}}
		}, want: "nil Session"},
		{name: "missing required handler", make: func() *smtpserver.Backend {
			backend := conformingBackend()
			base := backend.NewSession
			backend.NewSession = func(ctx context.Context, conn *smtpserver.ConnInfo, opts *smtpserver.NewSessionOptions) (*smtpserver.Session, error) {
				session, err := base(ctx, conn, opts)
				session.Rcpt = nil
				return session, err
			}
			return backend
		}, want: "Session.Rcpt"},
		{name: "auth without commit", make: func() *smtpserver.Backend {
			backend := conformingBackend()
			base := backend.NewSession
			backend.NewSession = func(ctx context.Context, conn *smtpserver.ConnInfo, opts *smtpserver.NewSessionOptions) (*smtpserver.Session, error) {
				session, err := base(ctx, conn, opts)
				session.Authenticate = func(context.Context, *smtpserver.Credentials, *smtpserver.AuthenticateOptions) (*smtpserver.AuthResult, error) {
					return nil, nil
				}
				return session, err
			}
			return backend
		}, want: "CommitAuth"},
		{name: "reader not consumed", make: func() *smtpserver.Backend {
			return dataBackend(func(context.Context, io.Reader, *smtpserver.DataOptions) (*smtpserver.DataResult, error) {
				return &smtpserver.DataResult{Recipients: smtp.DataResult{{Code: 550}}}, nil
			})
		}, want: "complete reader"},
		{name: "result and error", make: func() *smtpserver.Backend {
			return dataBackend(func(_ context.Context, reader io.Reader, _ *smtpserver.DataOptions) (*smtpserver.DataResult, error) {
				_, _ = io.Copy(io.Discard, reader)
				return &smtpserver.DataResult{Recipients: smtp.DataResult{{Code: 250}}}, errors.New("ambiguous")
			})
		}, want: "both a result and an error"},
		{name: "wrong cardinality", make: func() *smtpserver.Backend {
			return dataBackend(func(_ context.Context, reader io.Reader, _ *smtpserver.DataOptions) (*smtpserver.DataResult, error) {
				_, _ = io.Copy(io.Discard, reader)
				return nil, nil
			})
		}, want: "returned 0 results"},
		{name: "result without an answer", make: func() *smtpserver.Backend {
			return dataBackend(func(_ context.Context, reader io.Reader, _ *smtpserver.DataOptions) (*smtpserver.DataResult, error) {
				_, _ = io.Copy(io.Discard, reader)
				return &smtpserver.DataResult{Recipients: smtp.DataResult{{Code: 354}}}, nil
			})
		}, want: "has code 354"},
		{name: "class disagreement", make: func() *smtpserver.Backend {
			return dataBackend(func(_ context.Context, reader io.Reader, _ *smtpserver.DataOptions) (*smtpserver.DataResult, error) {
				_, _ = io.Copy(io.Discard, reader)
				return &smtpserver.DataResult{Recipients: smtp.DataResult{{Code: 550, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7, Detail: 1}}}}, nil
			})
		}, want: "classes disagree"},
		{name: "reset panic", make: func() *smtpserver.Backend {
			backend := conformingBackend()
			base := backend.NewSession
			backend.NewSession = func(ctx context.Context, conn *smtpserver.ConnInfo, opts *smtpserver.NewSessionOptions) (*smtpserver.Session, error) {
				session, err := base(ctx, conn, opts)
				session.Reset = func(context.Context, smtpserver.ResetReason, *smtpserver.ResetOptions) { panic("broken reset") }
				return session, err
			}
			return backend
		}, want: "panicked"},
		{name: "reset panic on a reason added later", make: func() *smtpserver.Backend {
			backend := conformingBackend()
			base := backend.NewSession
			backend.NewSession = func(ctx context.Context, conn *smtpserver.ConnInfo, opts *smtpserver.NewSessionOptions) (*smtpserver.Session, error) {
				session, err := base(ctx, conn, opts)
				session.Reset = func(_ context.Context, reason smtpserver.ResetReason, _ *smtpserver.ResetOptions) {
					switch reason {
					case smtpserver.ResetExplicit, smtpserver.ResetNewMail, smtpserver.ResetCompleted,
						smtpserver.ResetFailed, smtpserver.ResetStartTLS, smtpserver.ResetSessionEnd:
					default:
						panic("unknown reason")
					}
				}
				return session, err
			}
			return backend
		}, want: "unknown reason"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			problems := check(context.Background(), test.make(), normalizedOptions(nil))
			if !containsProblem(problems, test.want) {
				t.Fatalf("problems = %v, want containing %q", problems, test.want)
			}
		})
	}
}

// TestCheckInspectsEverySuccessReply runs each callback that returns a reply
// with nothing, a usable reply and an unusable one.
func TestCheckInspectsEverySuccessReply(t *testing.T) {
	callbacks := map[string]func(*smtpserver.Session, *smtpserver.SuccessReply, bool){
		"Mail": func(s *smtpserver.Session, reply *smtpserver.SuccessReply, none bool) {
			s.Mail = func(context.Context, string, *smtp.MailOptions, *smtpserver.MailOptions) (*smtpserver.MailResult, error) {
				if none {
					return nil, nil
				}
				return &smtpserver.MailResult{Reply: reply}, nil
			}
		},
		"Rcpt": func(s *smtpserver.Session, reply *smtpserver.SuccessReply, none bool) {
			s.Rcpt = func(context.Context, string, *smtp.RcptOptions, *smtpserver.RcptOptions) (*smtpserver.RcptResult, error) {
				if none {
					return nil, nil
				}
				return &smtpserver.RcptResult{Reply: reply}, nil
			}
		},
		"Verify": func(s *smtpserver.Session, reply *smtpserver.SuccessReply, none bool) {
			s.Verify = func(context.Context, string, *smtpserver.VerifyOptions) (*smtpserver.VerifyResult, error) {
				if none {
					return nil, nil
				}
				return &smtpserver.VerifyResult{Reply: reply}, nil
			}
		},
		"Expand": func(s *smtpserver.Session, reply *smtpserver.SuccessReply, none bool) {
			s.Expand = func(context.Context, string, *smtpserver.ExpandOptions) (*smtpserver.ExpandResult, error) {
				if none {
					return nil, nil
				}
				return &smtpserver.ExpandResult{Reply: reply}, nil
			}
		},
		"Help": func(s *smtpserver.Session, reply *smtpserver.SuccessReply, none bool) {
			s.Help = func(context.Context, string, *smtpserver.HelpOptions) (*smtpserver.HelpResult, error) {
				if none {
					return nil, nil
				}
				return &smtpserver.HelpResult{Reply: reply}, nil
			}
		},
		"ETRN": func(s *smtpserver.Session, reply *smtpserver.SuccessReply, none bool) {
			s.ETRN = func(context.Context, string, *smtpserver.ETRNOptions) (*smtpserver.ETRNResult, error) {
				if none {
					return nil, nil
				}
				return &smtpserver.ETRNResult{Reply: reply}, nil
			}
		},
	}
	replies := []struct {
		name  string
		reply *smtpserver.SuccessReply
		none  bool
		want  string
	}{
		{name: "nil result", none: true},
		{name: "nil reply"},
		{name: "usable", reply: &smtpserver.SuccessReply{Code: 251, Enhanced: smtp.EnhancedCode{Class: 2, Subject: 1, Detail: 5}, Lines: []string{"one", "two"}}},
		{name: "refusal", reply: &smtpserver.SuccessReply{Code: 550, Lines: []string{"no"}}, want: "code 550"},
		{name: "no line", reply: &smtpserver.SuccessReply{Code: 250}, want: "no line"},
		{name: "line break", reply: &smtpserver.SuccessReply{Code: 250, Lines: []string{"a\r\nb"}}, want: "cannot be sent"},
		{name: "C1 control character", reply: &smtpserver.SuccessReply{Code: 250, Lines: []string{"\u0085"}}, want: "cannot be sent"},
		{name: "broken UTF-8", reply: &smtpserver.SuccessReply{Code: 250, Lines: []string{"\xff"}}, want: "cannot be sent"},
		{name: "escape sequence", reply: &smtpserver.SuccessReply{Code: 250, Lines: []string{"\x1b[2J"}}, want: "cannot be sent"},
		{name: "wrong class", reply: &smtpserver.SuccessReply{Code: 250, Enhanced: smtp.EnhancedCode{Class: 4}, Lines: []string{"a"}}, want: "cannot be sent"},
	}
	for name, set := range callbacks {
		for _, test := range replies {
			t.Run(name+"/"+test.name, func(t *testing.T) {
				backend := conformingBackend()
				base := backend.NewSession
				backend.NewSession = func(ctx context.Context, conn *smtpserver.ConnInfo, opts *smtpserver.NewSessionOptions) (*smtpserver.Session, error) {
					session, err := base(ctx, conn, opts)
					set(session, test.reply, test.none)
					return session, err
				}
				problems := check(context.Background(), backend, normalizedOptions(nil))
				if test.want == "" {
					if len(problems) != 0 {
						t.Errorf("problems = %v, want none", problems)
					}
				} else if !containsProblem(problems, "Session."+name+" ") || !containsProblem(problems, test.want) {
					t.Errorf("problems = %v, want one naming Session.%s and %q", problems, name, test.want)
				}
			})
		}
	}
}

// TestCheckAcceptsARefusingOptionalHandler allows a backend not to know the
// fixture of an optional command.
func TestCheckAcceptsARefusingOptionalHandler(t *testing.T) {
	backend := conformingBackend()
	base := backend.NewSession
	backend.NewSession = func(ctx context.Context, conn *smtpserver.ConnInfo, opts *smtpserver.NewSessionOptions) (*smtpserver.Session, error) {
		session, err := base(ctx, conn, opts)
		session.Verify = func(context.Context, string, *smtpserver.VerifyOptions) (*smtpserver.VerifyResult, error) {
			return nil, &smtp.Error{Code: 550, Text: "No such user"}
		}
		session.ETRN = func(_ context.Context, domain string, _ *smtpserver.ETRNOptions) (*smtpserver.ETRNResult, error) {
			if domain != "example.test" {
				t.Errorf("ETRN domain = %q", domain)
			}
			return nil, &smtp.Error{Code: 459, Text: "Not allowed"}
		}
		return session, err
	}
	for _, recipient := range []string{"user@example.test", "postmaster"} {
		if problems := check(context.Background(), backend, normalizedOptions(&Options{Recipients: []string{recipient}})); len(problems) != 0 {
			t.Errorf("recipient %q: problems = %v, want none", recipient, problems)
		}
	}
}

func conformingBackend() *smtpserver.Backend {
	return dataBackend(func(_ context.Context, reader io.Reader, _ *smtpserver.DataOptions) (*smtpserver.DataResult, error) {
		_, _ = io.Copy(io.Discard, reader)
		return &smtpserver.DataResult{Recipients: smtp.DataResult{{Code: 250, Enhanced: smtp.EnhancedCode{Class: 2}}}}, nil
	})
}

func dataBackend(data func(context.Context, io.Reader, *smtpserver.DataOptions) (*smtpserver.DataResult, error)) *smtpserver.Backend {
	return &smtpserver.Backend{NewSession: func(context.Context, *smtpserver.ConnInfo, *smtpserver.NewSessionOptions) (*smtpserver.Session, error) {
		return &smtpserver.Session{
			Mail: func(context.Context, string, *smtp.MailOptions, *smtpserver.MailOptions) (*smtpserver.MailResult, error) {
				return nil, nil
			},
			Rcpt: func(context.Context, string, *smtp.RcptOptions, *smtpserver.RcptOptions) (*smtpserver.RcptResult, error) {
				return nil, nil
			},
			Data:  data,
			Reset: func(context.Context, smtpserver.ResetReason, *smtpserver.ResetOptions) {},
			Close: func(context.Context, *smtpserver.CloseOptions) {},
		}, nil
	}}
}

func containsProblem(problems []string, want string) bool {
	for _, problem := range problems {
		if strings.Contains(problem, want) {
			return true
		}
	}
	return false
}
