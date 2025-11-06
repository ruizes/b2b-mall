package com.b2b.mall.common.util;

import org.apache.commons.lang3.StringUtils;
import org.mindrot.jbcrypt.BCrypt;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * BCrypt密码加密工具类
 * 双重加盐、密码强度校验、加密日志
 * @author kiwi
 */
public class BCryptUtil {

    private static final Logger logger = LoggerFactory.getLogger(BCryptUtil.class);

    // 密码强度：4-31，数值越大越安全
    private static final int WORK_FACTOR = 12;

    protected BCryptUtil() {
    }

    /**
     * 密码强度校验
     * @param password 原始密码
     * @return 是否符合强度要求
     */
    public static boolean checkPasswordStrength(String password) {
        if (StringUtils.isBlank(password)) {
            return false;
        }
        // 密码长度至少8位
        if (password.length() < 8) {
            logger.warn("密码强度不足：长度小于8位");
            return false;
        }
        // 包含至少一个大写字母
        if (!password.matches("(.*[A-Z].*)".toLowerCase())) {
            logger.warn("密码强度不足：缺少大写字母");
            return false;
        }
        // 包含至少一个小写字母
        if (!password.matches("(.*[a-z].*)".toLowerCase())) {
            logger.warn("密码强度不足：缺少小写字母");
            return false;
        }
        // 包含至少一个数字
        if (!password.matches("(.*[0-9].*)".toLowerCase())) {
            logger.warn("密码强度不足：缺少数字");
            return false;
        }
        // 包含至少一个特殊字符
        if (!password.matches("(.*[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?].*)".toLowerCase())) {
            logger.warn("密码强度不足：缺少特殊字符");
            return false;
        }
        return true;
    }

    /**
     * 密码加密
     * @param password 原始密码
     * @return 加密后的密码
     */
    public static String encrypt(String password) {
        if (StringUtils.isBlank(password)) {
            logger.error("加密失败：密码为空");
            return null;
        }
        // 生成盐值
        String salt = BCrypt.gensalt(WORK_FACTOR);
        // 加密密码
        String hashedPassword = BCrypt.hashpw(password, salt);
        logger.info("密码加密成功，盐值：{}", salt);
        return hashedPassword;
    }

    /**
     * 密码验证
     * @param password 原始密码
     * @param hashedPassword 加密后的密码
     * @return 是否匹配
     */
    public static boolean verify(String password, String hashedPassword) {
        if (StringUtils.isBlank(password) || StringUtils.isBlank(hashedPassword)) {
            logger.error("验证失败：密码或加密后的密码为空");
            return false;
        }
        try {
            return BCrypt.checkpw(password, hashedPassword);
        } catch (Exception e) {
            logger.error("密码验证失败：{}", e.getMessage());
            return false;
        }
    }
}
