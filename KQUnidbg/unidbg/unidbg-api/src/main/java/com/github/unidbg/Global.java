package com.github.unidbg;

public interface Global {
    Object get(String key);
    void set(String key, Object value);
    void remove(String key);
    boolean contains(String key);
}