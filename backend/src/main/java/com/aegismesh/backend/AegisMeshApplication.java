package com.aegismesh.backend;

import com.aegismesh.backend.tenant.TenantIdentifierResolver;
import org.hibernate.context.spi.CurrentTenantIdentifierResolver;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.web.client.RestTemplateCustomizer;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.boot.autoconfigure.orm.jpa.HibernatePropertiesCustomizer;
import org.springframework.context.annotation.Bean;

@SpringBootApplication
@EnableScheduling
public class AegisMeshApplication {

    public static void main(String[] args) {
        SpringApplication.run(AegisMeshApplication.class, args);
    }

    /**
     * Hibernate discriminator-multitenancy resolver. Registered here (on the
     * application class) so it is also present in sliced test contexts that do
     * not component-scan regular @Configuration classes.
     */
    @Bean
    public CurrentTenantIdentifierResolver<String> tenantIdentifierResolver() {
        return new TenantIdentifierResolver();
    }

    @Bean
    public HibernatePropertiesCustomizer tenantIdentifierResolverCustomizer(
            CurrentTenantIdentifierResolver<String> tenantIdentifierResolver
    ) {
        return properties -> properties.put(
                "hibernate.tenant_identifier_resolver", tenantIdentifierResolver);
    }

    @Bean
    public RestTemplateCustomizer simpleClientHttpCustomizer() {
        return restTemplate -> restTemplate.setRequestFactory(
                new SimpleClientHttpRequestFactory());
    }
}
