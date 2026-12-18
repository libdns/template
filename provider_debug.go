package hostinger

import (
	"io"

	"github.com/pbergman/http-client-utils"
)

func (p *Provider) DebugOutputLevel() clientutils.OutputLevel {
	return p.DebugLevel
}

func (p *Provider) DebugOutput() io.Writer {
	return p.DebugOut
}

func (p *Provider) SetDebug(level clientutils.OutputLevel, writer io.Writer) {
	p.DebugLevel, p.DebugOut = level, writer
}
