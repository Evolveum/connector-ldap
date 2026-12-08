/*
 * Copyright (c) 2026 Evolveum
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.evolveum.polygon.connector.ldap.ad;

import org.apache.directory.api.ldap.model.schema.ObjectClass;
import org.identityconnectors.framework.common.objects.Attribute;
import org.identityconnectors.framework.common.objects.AttributeBuilder;
import org.identityconnectors.framework.common.objects.OperationalAttributes;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.testng.AssertJUnit.assertEquals;

/**
 * Object classes derived from user (e.g. computer) go through the userAccountControl composition on create.
 * An explicitly provided userAccountControl value must be kept (and combined with UAC flags), not replaced
 * by ADS_UF_NORMAL_ACCOUNT.
 */
public class TestAdComputerUserAccountControl {

    private static final int ADS_UF_NORMAL_ACCOUNT = 512;
    private static final int WORKSTATION_TRUST_ACCOUNT_PASSWD_NOTREQD = 4128;
    private static final int WORKSTATION_TRUST_ACCOUNT_PASSWD_NOTREQD_DISABLED = 4130;

    private static class TestableAdLdapConnector extends AdLdapConnector {
        private AdSchemaTranslator translator;

        @Override
        protected AdSchemaTranslator getSchemaTranslator() {
            if (translator == null) {
                translator = new AdSchemaTranslator(null, getConfiguration());
            }
            return translator;
        }
    }

    private TestableAdLdapConnector connector;
    private ObjectClass user;
    private ObjectClass computer;

    @BeforeMethod
    public void setUp() {
        AdLdapConfiguration configuration = new AdLdapConfiguration();
        configuration.setHost("ad.example.com");
        configuration.setBaseContext("dc=example,dc=com");
        connector = new TestableAdLdapConnector();
        connector.init(configuration);

        ObjectClass top = objectClass("2.5.6.0", "top");
        user = objectClass("1.2.840.113556.1.5.9", "user", top);
        computer = objectClass("1.2.840.113556.1.3.30", "computer", user);
    }

    private static ObjectClass objectClass(String oid, String name, ObjectClass... superiors) {
        ObjectClass oc = new ObjectClass(oid);
        oc.setNames(name);
        oc.addSuperior(superiors);
        return oc;
    }

    private List<Attribute> prepareAndGetUac(ObjectClass ldapObjectClass, Set<Attribute> createAttributes) {
        Set<Attribute> prepared = connector.prepareCreateConnIdAttributes(
                new org.identityconnectors.framework.common.objects.ObjectClass(ldapObjectClass.getName()),
                ldapObjectClass, createAttributes);
        return prepared.stream()
                .filter(a -> a.is(AdConstants.ATTRIBUTE_USER_ACCOUNT_CONTROL_NAME))
                .collect(Collectors.toList());
    }

    private static void assertSingleUac(List<Attribute> uac, int expected) {
        assertEquals("Expected exactly one userAccountControl attribute: " + uac, 1, uac.size());
        assertEquals(expected, ((Number) uac.get(0).getValue().get(0)).intValue());
    }

    @Test
    public void explicitUserAccountControlOnComputerCreateIsPreserved() {
        Set<Attribute> createAttributes = new HashSet<>();
        createAttributes.add(AttributeBuilder.build("sAMAccountName", "PC01$"));
        createAttributes.add(AttributeBuilder.build(AdConstants.ATTRIBUTE_USER_ACCOUNT_CONTROL_NAME,
                WORKSTATION_TRUST_ACCOUNT_PASSWD_NOTREQD));

        assertSingleUac(prepareAndGetUac(computer, createAttributes), WORKSTATION_TRUST_ACCOUNT_PASSWD_NOTREQD);
    }

    @Test
    public void enableFlagIsAppliedOnTopOfExplicitUserAccountControl() {
        Set<Attribute> createAttributes = new HashSet<>();
        createAttributes.add(AttributeBuilder.build("sAMAccountName", "PC02$"));
        createAttributes.add(AttributeBuilder.build(AdConstants.ATTRIBUTE_USER_ACCOUNT_CONTROL_NAME,
                WORKSTATION_TRUST_ACCOUNT_PASSWD_NOTREQD));
        createAttributes.add(AttributeBuilder.build(OperationalAttributes.ENABLE_NAME, Boolean.FALSE));

        assertSingleUac(prepareAndGetUac(computer, createAttributes), WORKSTATION_TRUST_ACCOUNT_PASSWD_NOTREQD_DISABLED);
    }

    @Test
    public void explicitUserAccountControlOnUserCreateIsPreserved() {
        // ADS_UF_NORMAL_ACCOUNT | ADS_UF_DONT_EXPIRE_PASSWD
        int normalAccountDontExpirePassword = 66048;
        Set<Attribute> createAttributes = new HashSet<>();
        createAttributes.add(AttributeBuilder.build("sAMAccountName", "jsmith"));
        createAttributes.add(AttributeBuilder.build(AdConstants.ATTRIBUTE_USER_ACCOUNT_CONTROL_NAME,
                normalAccountDontExpirePassword));

        assertSingleUac(prepareAndGetUac(user, createAttributes), normalAccountDontExpirePassword);
    }

    @Test
    public void userWithoutExplicitUserAccountControlGetsNormalAccount() {
        Set<Attribute> createAttributes = new HashSet<>();
        createAttributes.add(AttributeBuilder.build("sAMAccountName", "jdoe"));
        createAttributes.add(AttributeBuilder.build(OperationalAttributes.ENABLE_NAME, Boolean.TRUE));

        assertSingleUac(prepareAndGetUac(user, createAttributes), ADS_UF_NORMAL_ACCOUNT);
    }
}
