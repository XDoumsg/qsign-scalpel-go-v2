package com.tencent.mobileqq.dt.model;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import kotlin.io.FilesKt;

import java.io.File;
import java.nio.charset.Charset;

public class FEBound {
    private static final int LEVEL1 = 32;
    private static final int LEVEL2 = 16;
    private static final int TYPE_DECODE = 2;
    private static final int TYPE_ENCODE = 1;
    
    private final byte[][] mConfigDeCode = new byte[LEVEL1][LEVEL2];
    private final byte[][] mConfigEnCode = new byte[LEVEL1][LEVEL2];
    
    public FEBound(String baseDir) {
        File target = new File(baseDir, "dtconfig.json");
        String text = FilesKt.readText(target, Charset.defaultCharset());

        JSONObject object = JSON.parseObject(text);
        JSONArray en = object.getJSONArray("en");
        for (int i = 0; i < en.size(); i++) {
            JSONArray keys = en.getJSONArray(i);
            for (int j = 0; j < keys.size(); j++) {
                mConfigEnCode[i][j] = keys.getByteValue(j);
            }
        }

        JSONArray de = object.getJSONArray("de");
        for (int i = 0; i < de.size(); i++) {
            JSONArray keys = de.getJSONArray(i);
            for (int j = 0; j < keys.size(); j++) {
                mConfigDeCode[i][j] = keys.getByteValue(j);
            }
        }
    }

    public byte[] transform(int i, byte[] bArr) {
        try {
            byte[] bArr2 = new byte[bArr.length];
            byte[][] bArr3 = mConfigEnCode;
            if (bArr3.length == LEVEL1 && i == TYPE_ENCODE) {
                transformInner(bArr, bArr2, bArr3);
            } else {
                byte[][] bArr4 = mConfigDeCode;
                if (bArr4.length == LEVEL1 && i == TYPE_DECODE) {
                    transformInner(bArr, bArr2, bArr4);
                } else {
                    //a.a(TAG, (int) Type_Encode, "transform error!");
                }
            }
            return bArr2;
        } catch (Throwable th) {
            th.printStackTrace();
            //a.a(TAG, (int) Type_Encode, "encode error!" + th);
            return null;
        }
    }

    private void transformInner(byte[] bArr, byte[] bArr2, byte[][] bArr3) {
        for (int i = 0; i < bArr.length; i += TYPE_ENCODE) {
            int i2 = i * TYPE_DECODE;
            bArr2[i] = (byte) (bArr3[(i2 + TYPE_ENCODE) % LEVEL1][(byte) (bArr[i] & 15)] | (bArr3[i2 % LEVEL1][(byte) ((bArr[i] >> 4) & 15)] << 4));
        }
    }
}
