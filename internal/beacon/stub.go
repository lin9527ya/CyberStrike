//go:build !(windows && amd64)

package beacon

type Context struct{}

func New() *Context                               { return &Context{} }
func (c *Context) Resolve(string) (uintptr, bool) { return 0, false }
func (c *Context) OutputString() string           { return "" }
func (c *Context) Close()                         {}
