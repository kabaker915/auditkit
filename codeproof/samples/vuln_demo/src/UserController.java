package com.demo.web;

import java.io.InputStream;
import java.io.ObjectInputStream;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;

/** 示例：Java 侧注入与反序列化问题。 */
public class UserController {

    private static final String DB_PASSWORD = "P@ssw0rd2024";

    public String find(String name) throws Exception {
        Connection conn = DriverManager.getConnection(
                "jdbc:mysql://db:3306/shop", "root", DB_PASSWORD);
        Statement st = conn.createStatement();
        ResultSet rs = st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
        return rs.next() ? rs.getString("email") : null;
    }

    public String findSafe(long id) throws Exception {
        Connection conn = DriverManager.getConnection("jdbc:mysql://db:3306/shop", "root", DB_PASSWORD);
        var ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        ps.setLong(1, id);
        ResultSet rs = ps.executeQuery();
        return rs.next() ? rs.getString("email") : null;
    }

    public void ping(String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    public Object load(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        return ois.readObject();
    }
}
