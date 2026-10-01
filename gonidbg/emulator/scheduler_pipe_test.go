package emulator

import (
 "encoding/binary"
 "testing"
 "github.com/sisi0318/gonidbg/internal/emu"
 "github.com/sisi0318/gonidbg/internal/kernel"
 "github.com/sisi0318/gonidbg/internal/memory"
)

type pipeSchedulerBackend struct { futexTestBackend; data map[uint64]byte; active bool }
func (b *pipeSchedulerBackend) MemRead(a, n uint64) ([]byte,error) { out:=make([]byte,n); for i:=range out { out[i]=b.data[a+uint64(i)] }; return out,nil }
func (b *pipeSchedulerBackend) MemWrite(a uint64, p []byte) error { for i,v:=range p { b.data[a+uint64(i)]=v }; return nil }
func (b *pipeSchedulerBackend) Start(a,z uint64) error { if b.active { panic("nested backend Start") }; b.active=true; defer func(){b.active=false}(); b.start(); return nil }

func TestPipeSchedulerReadAndReadv(t *testing.T) {
 for _, vector := range []bool{false,true} { for _, main := range []bool{false,true} {
  t.Run(map[bool]string{false:"read",true:"readv"}[vector]+map[bool]string{false:"Fiber",true:"Main"}[main],func(t *testing.T){
   b:=&pipeSchedulerBackend{futexTestBackend:futexTestBackend{regs:map[emu.Reg]uint64{}},data:map[uint64]byte{}}
   c:=&kernel.Context{B:b,Mem:memory.NewSpace()}; c.Mem.Map(0x1000,4096,3,"pipe")
   e:=&Emulator{be:b,kctx:c}; c.PipeReadWait=e.parkPipeRead
   call:=func(n uint64,args ...uint64) int64 { b.regs[emu.RegX8]=n; for i,v:=range args { b.regs[emu.Reg(int(emu.RegX0)+i)]=v }; c.Dispatch(); return int64(b.regs[emu.RegX0]) }
   if r:=call(kernel.SYS_pipe2,0x1000,0); r!=0 {t.Fatal(r)}
   raw,_:=b.MemRead(0x1000,8); rd,wr:=uint64(binary.LittleEndian.Uint32(raw)),uint64(binary.LittleEndian.Uint32(raw[4:]))
   b.MemWrite(0x1100,[]byte("ok")); var iov [32]byte; binary.LittleEndian.PutUint64(iov[:],0x1200);binary.LittleEndian.PutUint64(iov[8:],1);binary.LittleEndian.PutUint64(iov[16:],0x1201);binary.LittleEndian.PutUint64(iov[24:],3);b.MemWrite(0x1300,iov[:])
   read:=func() { if vector {call(kernel.SYS_readv,rd,0x1300,2)} else {call(kernel.SYS_read,rd,0x1200,4)} }
   waiter:=&fiber{id:1,state:fsRunnable}; producer:=&fiber{id:2,state:fsRunnable}; resumes:=0
   e.fibers=[]*fiber{producer}; if !main { e.fibers=[]*fiber{waiter,producer} }
   b.start=func(){
    b.regs[emu.RegPC]=0x2000
    if e.curFiber==producer {if r:=call(kernel.SYS_write,wr,0x1100,2);r!=2 {t.Fatal(r)}; b.regs[emu.RegPC]=sentinel;return}
    if resumes==0 {resumes++;read();return}
    if b.regs[emu.RegX0]!=2 {t.Fatalf("resumed result %d",b.regs[emu.RegX0])};resumes++;b.regs[emu.RegPC]=sentinel
   }
   if main { read();if e.mainPoll==nil {t.Fatal("not parked")};if err:=e.driveMainPoll();err!=nil {t.Fatal(err)};if b.regs[emu.RegX0]!=2 {t.Fatal("wrong main result")} } else { if _,err:=e.RunThreads();err!=nil {t.Fatal(err)};if resumes!=2||waiter.state!=fsDone {t.Fatalf("resumes=%d state=%d",resumes,waiter.state)} }
   got,_:=b.MemRead(0x1200,2);if string(got)!="ok" {t.Fatalf("got %q",got)}
  })
 } }
}

func TestPipeSchedulerNoProducerIsExplicitError(t *testing.T) {
 b:=&futexTestBackend{regs:map[emu.Reg]uint64{}}
 e:=&Emulator{be:b,kctx:&kernel.Context{}}
 e.parkPipeRead(func()int64{return -11})
 if err:=e.driveMainPoll();err==nil || e.mainPoll!=nil {t.Fatal("missing deadlock error or pending leak")}
}
