package jni

type IFEKitLogEntry struct {
	Level   string
	Tag     string
	Message string
	Text    string
}

func registerChannelHandlers(r *Registry) {
	r.RegisterVoid("com/tencent/mobileqq/fe/IFEKitLog->i(Ljava/lang/String;ILjava/lang/String;)V", func(ctx *CallContext) {
		recordIFEKitLog(ctx, "info")
	})
	r.RegisterVoid("com/tencent/mobileqq/fe/IFEKitLog->e(Ljava/lang/String;ILjava/lang/String;)V", func(ctx *CallContext) {
		recordIFEKitLog(ctx, "error")
	})
	r.RegisterVoid("com/tencent/mobileqq/fe/IFEKitLog->d(Ljava/lang/String;ILjava/lang/String;)V", func(ctx *CallContext) {
		recordIFEKitLog(ctx, "debug")
	})
	r.RegisterVoid("com/tencent/mobileqq/dt/Dtn->initLog(Lcom/tencent/mobileqq/fe/IFEKitLog;)V", func(ctx *CallContext) {})
	r.RegisterVoid("com/tencent/mobileqq/channel/ChannelProxy->sendMessageInner(Ljava/lang/String;[BJ)V", recordChannelPacket)
	r.RegisterVoid("com/tencent/mobileqq/channel/ChannelProxy->sendMessage(Ljava/lang/String;[BJ)V", recordChannelPacket)
}

func recordChannelPacket(ctx *CallContext) {
	if ctx.State == nil || ctx.State.AddPacket == nil {
		return
	}
	cmd := ctx.Args.GetStringArg(0)
	dataHex := byteArrayHex(ctx.Args.GetObjectArg(1))
	callbackID := ctx.Args.GetLongArg(2)
	if callbackID == -1 {
		return
	}
	ctx.State.AddPacket(cmd, dataHex, callbackID)
}

func recordIFEKitLog(ctx *CallContext, level string) {
	if ctx == nil || ctx.State == nil || !ctx.State.Verbose || ctx.State.SetGlobal == nil {
		return
	}
	tag := ctx.Args.GetStringArg(0)
	message := ctx.Args.GetStringArg(2)
	entry := IFEKitLogEntry{
		Level:   level,
		Tag:     tag,
		Message: message,
		Text:    tag + level + ": " + message,
	}
	logs := []IFEKitLogEntry{}
	if ctx.State.GetGlobal != nil {
		if value, ok := ctx.State.GetGlobal("IFEKitLogs"); ok {
			if typed, ok := value.([]IFEKitLogEntry); ok {
				logs = append(logs, typed...)
			}
		}
	}
	logs = append(logs, entry)
	ctx.State.SetGlobal("IFEKitLogs", logs)
}
