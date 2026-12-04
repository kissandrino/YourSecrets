package com.yoursecrets.hider;

interface IPackageHiderService {
    int setPackageHidden(String packageName, boolean hidden);
    void destroy();
}
