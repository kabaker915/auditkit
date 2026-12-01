package com.example.portal.service;

import java.io.FileInputStream;
import java.io.ObjectInputStream;
import java.sql.Connection;
import java.sql.Statement;

public class UserService {

    private Connection conn;

    public String findByName(String name) throws Exception {
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
        return name;
    }

    public Object loadSession(String path) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(new FileInputStream(path));
        return ois.readObject();
    }

    public void ping(String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    public String randomToken() {
        java.util.Random random = new java.util.Random();
        return "token-" + random.nextInt(999999);
    }
}
