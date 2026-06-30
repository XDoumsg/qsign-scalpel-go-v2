@file:OptIn(ExperimentalSerializationApi::class)
package com.tencent.mobileqq.channel

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonNames

@Serializable
data class SsoPacket(
    @SerialName("cmd") val cmd: String,
    @SerialName("body") val body: String,
    @JsonNames("callback_id") val callbackId: Long
)
