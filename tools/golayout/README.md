# golayout

Checks how Go code breaks calls, signatures, and composite literals across lines, as
[AGENTS.md](../../AGENTS.md) (Go) asks:

- A call, parameter list, result list, or composite literal that spans lines breaks the line after
  its opening bracket, ends its last element with a comma, and puts the closing bracket on a line
  of its own. A list that hugs one multi-line element stays as it is: every other element is on
  the line of the opening bracket or of the closing one, as in `t.Run(name, func(t *testing.T) {`.
- In a composite literal with key-value pairs on single lines, a value spans lines only when it is
  a composite literal, a function literal, or a concatenation of string literals. Any other value
  breaks gofmt's alignment of the pairs around it. Move it into a local variable.

## Use

From this directory, check the whole repository:

```bash
go run . ../..
```

From the repository root, fix one module:

```bash
go -C tools/golayout run . -w ../../server/go
```

`-w` rewrites every finding of the first kind. It joins the elements onto the line of the brackets
when they fit in 100 columns, then onto one line of their own, and otherwise keeps their line
breaks. It leaves findings of the second kind, which need a new variable.

The command prints one line for each finding and exits with status 1 when it finds any. It skips
`testdata`, `vendor`, and hidden directories.

## Test

```bash
go test ./...
```
