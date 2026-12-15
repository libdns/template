package client

import (
	"context"
)

type SetAction uint8

const (
	SetActionAppend SetAction = 1 << iota // 1
	SetActionGet                          // 2
	SetActionSet                          // 4
	SetActionDelete                       // 8
	SetActionList                         // 16
)

type contextKey string

const setActionCtxKey contextKey = "set_action_mode"

func WithSetAction(ctx context.Context, action SetAction) context.Context {
	return context.WithValue(ctx, setActionCtxKey, action)
}

func getContextAction(ctx context.Context) SetAction {

	if v, o := ctx.Value(setActionCtxKey).(SetAction); o {
		return v
	}

	return SetAction(0)
}
