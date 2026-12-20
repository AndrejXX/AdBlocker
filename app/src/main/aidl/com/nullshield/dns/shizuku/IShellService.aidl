package com.nullshield.dns.shizuku;

interface IShellService {
    void destroy() = 16777114;
    String exec(in String command) = 1;
}
