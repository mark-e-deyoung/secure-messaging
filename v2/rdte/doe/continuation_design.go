package doe

import _ "embed"

//go:embed media_design.json
var mediaDesign []byte
//go:embed openloop_design.json
var openloopDesign []byte
func MediaDesign()[]byte{return append([]byte(nil),mediaDesign...)}
func OpenloopDesign()[]byte{return append([]byte(nil),openloopDesign...)}
