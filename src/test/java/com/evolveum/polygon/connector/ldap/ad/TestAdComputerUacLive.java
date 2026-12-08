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

import org.identityconnectors.common.security.GuardedString;
import org.identityconnectors.framework.api.APIConfiguration;
import org.identityconnectors.framework.api.ConnectorFacade;
import org.identityconnectors.framework.api.ConnectorFacadeFactory;
import org.identityconnectors.framework.common.objects.*;
import org.identityconnectors.test.common.TestHelpers;
import org.testng.AssertJUnit;
import org.testng.SkipException;
import org.testng.annotations.Test;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Live check against a real Active Directory: create a computer object with an explicit
 * userAccountControl value (as midPoint mappings do), read it back and delete it.
 * Skipped unless all test.ad.* system properties are set.
 */
public class TestAdComputerUacLive {

    private static final ObjectClass OC_COMPUTER = new ObjectClass("computer");
    private static final int UAC_WORKSTATION_TRUST_ACCOUNT_PASSWD_NOTREQD = 4128;

    private static final String P = "test.ad.";
    private static final String[] REQUIRED = {
            P + "host", P + "port", P + "connectionSecurity", P + "bindDn", P + "bindPassword",
            P + "baseContext", P + "computerContainer"
    };

    @Test
    public void test100ComputerCreateKeepsExplicitUacLdapSchema() {
        runScenario(false);
    }

    @Test
    public void test110ComputerCreateKeepsExplicitUacNativeAdSchema() {
        runScenario(true);
    }

    private void runScenario(boolean nativeAdSchema) {
        String[] missing = Arrays.stream(REQUIRED).filter(p -> System.getProperty(p) == null).toArray(String[]::new);
        if (missing.length != 0) {
            throw new SkipException("Missing properties: " + Arrays.toString(missing));
        }

        ConnectorFacade connector = createConnector(nativeAdSchema);
        connector.test();

        Class<?> uacType = connector.schema().findObjectClassInfo(OC_COMPUTER.getObjectClassValue())
                .getAttributeInfo().stream()
                .filter(ai -> ai.getName().equalsIgnoreCase(AdConstants.ATTRIBUTE_USER_ACCOUNT_CONTROL_NAME))
                .findFirst().map(AttributeInfo::getType).orElse(null);
        System.out.println("[nativeAdSchema=" + nativeAdSchema + "] userAccountControl schema type: " + uacType);
        Object uacValue = Long.class.equals(uacType)
                ? (Object) (long) UAC_WORKSTATION_TRUST_ACCOUNT_PASSWD_NOTREQD
                : (Object) UAC_WORKSTATION_TRUST_ACCOUNT_PASSWD_NOTREQD;

        String suffix = String.valueOf(System.currentTimeMillis() % 100_000_000L);
        String cn = "ZZUAC" + suffix;
        String dn = "CN=" + cn + "," + System.getProperty(P + "computerContainer");

        Set<Attribute> attrs = new HashSet<>();
        attrs.add(AttributeBuilder.build(Name.NAME, dn));
        attrs.add(AttributeBuilder.build("cn", cn));
        attrs.add(AttributeBuilder.build("sAMAccountName", cn + "$"));
        attrs.add(AttributeBuilder.build(AdConstants.ATTRIBUTE_USER_ACCOUNT_CONTROL_NAME, uacValue));
        attrs.add(AttributeBuilder.build("description", "Temporary connector-ldap UAC test object, safe to delete"));

        Uid uid;
        try {
            uid = connector.create(OC_COMPUTER, attrs, null);
        } catch (RuntimeException e) {
            System.out.println("[nativeAdSchema=" + nativeAdSchema + "] CREATE FAILED for " + dn + ": " + e);
            throw e;
        }
        System.out.println("[nativeAdSchema=" + nativeAdSchema + "] created " + dn + " uid=" + uid.getUidValue());

        try {
            OperationOptionsBuilder oob = new OperationOptionsBuilder();
            oob.setAttributesToGet(AdConstants.ATTRIBUTE_USER_ACCOUNT_CONTROL_NAME, "sAMAccountName",
                    OperationalAttributes.ENABLE_NAME);
            ConnectorObject obj = connector.getObject(OC_COMPUTER, uid, oob.build());
            Attribute uacAttr = obj.getAttributeByName(AdConstants.ATTRIBUTE_USER_ACCOUNT_CONTROL_NAME);
            System.out.println("[nativeAdSchema=" + nativeAdSchema + "] read back: " + obj.getAttributes());
            AssertJUnit.assertNotNull("userAccountControl not returned", uacAttr);
            AssertJUnit.assertEquals("userAccountControl of created computer",
                    (long) UAC_WORKSTATION_TRUST_ACCOUNT_PASSWD_NOTREQD,
                    ((Number) uacAttr.getValue().get(0)).longValue());
        } finally {
            connector.delete(OC_COMPUTER, uid, null);
            System.out.println("[nativeAdSchema=" + nativeAdSchema + "] deleted " + dn);
        }
    }

    private ConnectorFacade createConnector(boolean nativeAdSchema) {
        AdLdapConfiguration config = new AdLdapConfiguration();
        config.setHost(System.getProperty(P + "host"));
        config.setPort(Integer.parseInt(System.getProperty(P + "port")));
        config.setConnectionSecurity(System.getProperty(P + "connectionSecurity"));
        config.setBindDn(System.getProperty(P + "bindDn"));
        config.setBindPassword(new GuardedString(System.getProperty(P + "bindPassword").toCharArray()));
        config.setBaseContext(System.getProperty(P + "baseContext"));
        config.setAllowUntrustedSsl(Boolean.parseBoolean(System.getProperty(P + "allowUntrustedSsl", "false")));
        config.setPagingStrategy("spr");
        config.setNativeAdSchema(nativeAdSchema);
        // rawUserAccountControlAttribute and tweakSchema stay at their defaults (false / true), as in a typical resource.

        APIConfiguration impl = TestHelpers.createTestConfiguration(AdLdapConnector.class, config);
        return ConnectorFacadeFactory.getInstance().newInstance(impl);
    }
}
