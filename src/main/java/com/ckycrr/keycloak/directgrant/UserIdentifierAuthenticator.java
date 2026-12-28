package com.ckycrr.keycloak.directgrant;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.directgrant.ValidateUsername;
import org.keycloak.models.UserModel;

/**
 * Keycloak's "Username Validation" direct grant step, except that the {@code username} parameter may
 * also be an email or a mobile number. Everything else is Keycloak's standard behaviour.
 */
public class UserIdentifierAuthenticator extends ValidateUsername {

    public static final String PROVIDER_ID = "ckycrr-direct-grant-user-identifier";
    private static final String MOBILE_ATTRIBUTE = "mobile";

    private final UserIdentifierResolver resolver = new UserIdentifierResolver(MOBILE_ATTRIBUTE);

    @Override
    protected String retrieveUsername(AuthenticationFlowContext context) {
        String identifier = super.retrieveUsername(context);
        if (identifier == null || identifier.isBlank()) {
            return identifier;
        }
        UserModel user = resolver.resolve(context.getSession(), context.getRealm(), identifier);
        return user == null ? identifier : user.getUsername();
    }

    @Override public String getId() { return PROVIDER_ID; }
    @Override public String getDisplayType() { return "CKYCRR Username, Email or Mobile Validation"; }

    @Override
    public String getHelpText() {
        return "Validates the 'username' form parameter, which may be a username, email or mobile number.";
    }
}
