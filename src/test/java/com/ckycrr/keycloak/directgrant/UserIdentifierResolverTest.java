package com.ckycrr.keycloak.directgrant;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;

import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class UserIdentifierResolverTest {

    private static final String MOBILE = "9876543210";

    private final KeycloakSession session = mock(KeycloakSession.class);
    private final RealmModel realm = mock(RealmModel.class);
    private final UserProvider users = mock(UserProvider.class);
    private final UserModel user = mock(UserModel.class);
    private final UserIdentifierResolver resolver = new UserIdentifierResolver("mobile");

    @BeforeEach
    void setUp() {
        when(session.users()).thenReturn(users);
        when(users.searchForUserByUserAttributeStream(any(), any(), any())).thenAnswer(i -> Stream.empty());
    }

    private void mobileMatches(UserModel... matches) {
        when(users.searchForUserByUserAttributeStream(realm, "mobile", MOBILE)).thenAnswer(i -> Stream.of(matches));
    }

    @Test
    void findsByUsername() {
        when(users.getUserByUsername(realm, "alice")).thenReturn(user);
        assertSame(user, resolver.resolve(session, realm, " alice "));
    }

    @Test
    void findsByEmail() {
        when(users.getUserByEmail(realm, "alice@example.com")).thenReturn(user);
        assertSame(user, resolver.resolve(session, realm, "alice@example.com"));
    }

    @Test
    void ignoresEmailWhenRealmAllowsDuplicates() {
        when(realm.isDuplicateEmailsAllowed()).thenReturn(true);
        assertNull(resolver.resolve(session, realm, "alice@example.com"));
        verify(users, never()).getUserByEmail(any(), any());
    }

    @Test
    void findsByMobileWithOrWithoutCountryCode() {
        mobileMatches(user);
        assertSame(user, resolver.resolve(session, realm, MOBILE));
        assertSame(user, resolver.resolve(session, realm, "+91 98765-43210"));
    }

    @Test
    void rejectsMobileSharedByTwoUsers() {
        mobileMatches(user, mock(UserModel.class));
        assertNull(resolver.resolve(session, realm, MOBILE));
    }

    @Test
    void doesNotSearchAttributesForNonNumericInput() {
        assertNull(resolver.resolve(session, realm, "nobody"));
        verify(users, never()).searchForUserByUserAttributeStream(any(), any(), any());
    }
}
