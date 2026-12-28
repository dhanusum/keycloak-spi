package com.ckycrr.keycloak.directgrant;

import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/** Finds a user by username, then email, then mobile number (a user attribute). */
class UserIdentifierResolver {

    private static final Logger LOG = Logger.getLogger(UserIdentifierResolver.class);
    private static final Pattern MOBILE = Pattern.compile("^\\+?\\d{6,15}$");
    private static final String INDIA_PREFIX = "+91";

    private final String mobileAttribute;

    UserIdentifierResolver(String mobileAttribute) {
        this.mobileAttribute = mobileAttribute;
    }

    /** Returns null when nobody matches, or when a mobile number matches more than one user. */
    UserModel resolve(KeycloakSession session, RealmModel realm, String identifier) {
        String value = identifier.trim();

        UserModel user = session.users().getUserByUsername(realm, value);
        if (user != null) {
            return user;
        }
        if (value.contains("@")) {
            // With duplicate emails allowed, an email does not identify a single user.
            return realm.isDuplicateEmailsAllowed() ? null : session.users().getUserByEmail(realm, value);
        }
        return findByMobile(session, realm, value.replaceAll("[\\s-]", ""));
    }

    private UserModel findByMobile(KeycloakSession session, RealmModel realm, String mobile) {
        if (!MOBILE.matcher(mobile).matches()) {
            return null;
        }
        // Mobiles are stored without a country code, so also accept +91XXXXXXXXXX.
        Set<String> candidates = new LinkedHashSet<>();
        candidates.add(mobile);
        if (mobile.startsWith(INDIA_PREFIX)) {
            candidates.add(mobile.substring(INDIA_PREFIX.length()));
        }

        for (String candidate : candidates) {
            List<UserModel> matches = session.users()
                    .searchForUserByUserAttributeStream(realm, mobileAttribute, candidate)
                    .limit(2)
                    .toList();
            if (matches.size() > 1) {
                // Keycloak does not enforce unique attributes. Never guess whose account it is.
                LOG.warnf("Direct grant: mobile number is shared by several users realm=%s userIds=%s,%s",
                        realm.getName(), matches.get(0).getId(), matches.get(1).getId());
                return null;
            }
            if (matches.size() == 1) {
                return matches.get(0);
            }
        }
        return null;
    }
}
