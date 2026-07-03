package compat

const (
	CodeSuccess       = 20000
	CodeBadRequest    = 40000
	CodeUnauthorized  = 40100
	CodeForbidden     = 40300
	CodeServerError   = 50000
	CodeFail          = 51000
	CodeInvalidParams = 52000
)

type LegacyResponse struct {
	Code    int    `json:"code"`
	Message string `json:"message,omitempty"`
	Data    any    `json:"data"`
}

func Success(data any) LegacyResponse {
	return LegacyResponse{Code: CodeSuccess, Message: "操作成功", Data: data}
}

func Failure(code int, message string) LegacyResponse {
	return LegacyResponse{Code: code, Message: message}
}

func FailureWithData(code int, message string, data any) LegacyResponse {
	return LegacyResponse{Code: code, Message: message, Data: data}
}
