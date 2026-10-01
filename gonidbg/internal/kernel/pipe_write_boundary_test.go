package kernel

import (
 "testing"
 "github.com/sisi0318/gonidbg/internal/memory"
)
func TestPipeWriteShortBackendReadPreservesQueue(t *testing.T){
 b:=&shortPipeVectorBackend{testBackend:newTestBackend()}
 c:=&Context{B:b,Mem:memory.NewSpace()}
 if err:=c.Mem.Map(0x1000,4096,3,"input");err!=nil{t.Fatal(err)}
 pair:=&pipePair{data:[]byte("old")}
 writer:=&openFile{pipe:pair}
 c.fdTable()[3]=&openFile{pipe:pair,pipeRead:true}
 c.fdTable()[4]=writer
 if got:=sysWrite(c,[6]uint64{4,0x1000,3});got!=-EFAULT{t.Fatal(got)}
 if writer.pos!=0||string(pair.data)!="old"{t.Fatal("failed copy modified pipe")}
}
