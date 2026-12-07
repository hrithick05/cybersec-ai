package com.aegismesh.backend.action;

import java.net.InetAddress;
import java.net.UnknownHostException;

public final class ActionTargetValidator {

    private ActionTargetValidator() {
    }

    public static boolean isPublicIp(String value) {
        if (value == null || value.length() > 45
                || !(value.matches("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}")
                || value.matches("[0-9a-fA-F:.]+") && value.contains(":"))) {
            return false;
        }
        try {
            byte[] address = InetAddress.getByName(value).getAddress();
            if (address.length == 4) {
                int first = Byte.toUnsignedInt(address[0]);
                int second = Byte.toUnsignedInt(address[1]);
                if (first == 0 || first == 10 || first == 127 || first >= 224
                        || first == 169 && second == 254
                        || first == 172 && second >= 16 && second <= 31
                        || first == 192 && second == 168
                        || first == 100 && second >= 64 && second <= 127
                        || first == 192 && second == 0
                        || first == 198 && (second == 18 || second == 19)
                        || first == 198 && second == 51
                        || first == 203 && second == 0) {
                    return false;
                }
                return true;
            }
            if (address.length == 16) {
                int first = Byte.toUnsignedInt(address[0]);
                if ((first & 0xe0) != 0x20 || first == 0x3f && address[1] == (byte) 0xff) {
                    return false;
                }
                if ((first & 0xfe) == 0xfc || first == 0xfe && (address[1] & 0xc0) == 0x80) {
                    return false;
                }
                return true;
            }
            return false;
        } catch (UnknownHostException ex) {
            return false;
        }
    }
}
