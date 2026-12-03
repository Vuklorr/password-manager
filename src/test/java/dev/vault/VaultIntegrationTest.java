package dev.vault;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Map;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
import org.springframework.http.MediaType;

@SpringBootTest
@AutoConfigureMockMvc
class VaultIntegrationTest {
    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired JdbcTemplate db;
    @Autowired VaultService service;

    String register(String email, String key) throws Exception {
        return json.readTree(mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
            .content(json.writeValueAsString(Map.of("email",email,"salt",VaultService.randomBase64(32),"authKey",key))))
            .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString()).get("token").asText();
    }
    String body(long revision) throws Exception {
        return json.writeValueAsString(Map.of("iv",VaultService.randomBase64(12),"ciphertext",VaultService.randomBase64(80),"revision",revision));
    }
    @Test void registrationLoginRevocationAndNoPlaintextCredentialStorage() throws Exception {
        String email = "alice-"+UUID.randomUUID()+"@example.com", key = VaultService.randomBase64(32);
        String token = register(email,key);
        String stored = db.queryForObject("SELECT verifier FROM vault_user WHERE email = ?",String.class,email);
        assertThat(stored).startsWith("$2a$12$").isNotEqualTo(key);
        String salt = db.queryForObject("SELECT salt FROM vault_user WHERE email = ?",String.class,email);
        assertThat(db.queryForObject("SELECT count(*) FROM vault_session WHERE token_hash = ?",Integer.class,token)).isZero();
        mvc.perform(post("/api/auth/params").contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(Map.of("email",email))))
            .andExpect(status().isOk()).andExpect(jsonPath("$.iterations").value(600000)).andExpect(jsonPath("$.salt").value(salt));
        mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
            .content(json.writeValueAsString(Map.of("email",email,"authKey",VaultService.randomBase64(32)))))
            .andExpect(status().isUnauthorized());
        mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
            .content(json.writeValueAsString(Map.of("email",email,"authKey",key)))).andExpect(status().isOk());
        mvc.perform(post("/api/auth/logout").header("Authorization","Bearer "+token)).andExpect(status().isNoContent());
        mvc.perform(get("/api/entries").header("Authorization","Bearer "+token)).andExpect(status().isUnauthorized());
    }
    @Test void entriesAreIsolatedAndStaleUpdatesAreRejected() throws Exception {
        String alice = register("a-"+UUID.randomUUID()+"@example.com", VaultService.randomBase64(32));
        String bob = register("b-"+UUID.randomUUID()+"@example.com", VaultService.randomBase64(32));
        String id = UUID.randomUUID().toString();
        String request = body(0);
        JsonNode encrypted = json.readTree(request);
        String iv = encrypted.get("iv").asText(), ciphertext = encrypted.get("ciphertext").asText();
        mvc.perform(put("/api/entries/"+id).header("Authorization","Bearer "+alice).contentType(MediaType.APPLICATION_JSON).content(request))
            .andExpect(status().isOk()).andExpect(jsonPath("$.revision").value(1));
        assertThat(db.queryForMap("SELECT iv, ciphertext FROM vault_entry WHERE id = ?",UUID.fromString(id)))
            .containsEntry("iv",iv).containsEntry("ciphertext",ciphertext);
        mvc.perform(get("/api/entries").header("Authorization","Bearer "+alice)).andExpect(status().isOk())
            .andExpect(jsonPath("$[0].iv").value(iv)).andExpect(jsonPath("$[0].ciphertext").value(ciphertext));
        mvc.perform(get("/api/entries").header("Authorization","Bearer "+bob)).andExpect(status().isOk()).andExpect(content().json("[]"));
        mvc.perform(put("/api/entries/"+id).header("Authorization","Bearer "+bob).contentType(MediaType.APPLICATION_JSON).content(body(1)))
            .andExpect(status().isConflict());
        mvc.perform(delete("/api/entries/"+id).header("Authorization","Bearer "+bob)).andExpect(status().isNotFound());
        mvc.perform(put("/api/entries/"+id).header("Authorization","Bearer "+alice).contentType(MediaType.APPLICATION_JSON).content(body(1)))
            .andExpect(status().isOk()).andExpect(jsonPath("$.revision").value(2));
        mvc.perform(put("/api/entries/"+id).header("Authorization","Bearer "+alice).contentType(MediaType.APPLICATION_JSON).content(body(1)))
            .andExpect(status().isConflict());
        mvc.perform(delete("/api/entries/"+id).header("Authorization","Bearer "+alice)).andExpect(status().isNoContent());
    }
    @Test void expiredSessionsAndMalformedPayloadsAreRejected() throws Exception {
        String token = register("expiry-"+UUID.randomUUID()+"@example.com",VaultService.randomBase64(32));
        mvc.perform(put("/api/entries/"+UUID.randomUUID()).header("Authorization","Bearer "+token).contentType(MediaType.APPLICATION_JSON)
            .content("{\"iv\":\"bad\",\"ciphertext\":\"plaintext\",\"revision\":0}")).andExpect(status().isBadRequest());
        mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON).content("{}"))
            .andExpect(status().isBadRequest());
        db.update("UPDATE vault_session SET expires_at = ? WHERE token_hash = ?", Timestamp.from(Instant.now().minusSeconds(1)),VaultService.hash(token));
        mvc.perform(get("/api/entries").header("Authorization","Bearer "+token)).andExpect(status().isUnauthorized());
        mvc.perform(get("/")).andExpect(status().isOk())
            .andExpect(header().string("Cache-Control","no-store"))
            .andExpect(header().exists("Content-Security-Policy"))
            .andExpect(header().string("X-Frame-Options","DENY"));
    }
    @Test void loginHasAccountRateLimit() throws Exception {
        String email = "rate-"+UUID.randomUUID()+"@example.com";
        for (int i=0;i<10;i++) mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
            .content(json.writeValueAsString(Map.of("email",email,"authKey",VaultService.randomBase64(32)))))
            .andExpect(status().isUnauthorized());
        mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
            .content(json.writeValueAsString(Map.of("email",email,"authKey",VaultService.randomBase64(32)))))
            .andExpect(status().isTooManyRequests());
    }
    @Test void importsAreValidatedIsolatedTransactionalAndSafeToRetry() throws Exception {
        String aliceEmail = "import-a-"+UUID.randomUUID()+"@example.com";
        String alice = register(aliceEmail, VaultService.randomBase64(32));
        String bob = register("import-b-"+UUID.randomUUID()+"@example.com", VaultService.randomBase64(32));
        UUID ownId = UUID.randomUUID(), foreignId = UUID.randomUUID(), newId = UUID.randomUUID();
        mvc.perform(put("/api/entries/"+foreignId).header("Authorization","Bearer "+bob)
            .contentType(MediaType.APPLICATION_JSON).content(body(0))).andExpect(status().isOk());
        Map<String,Object> ownEntry = Map.of("id",ownId,"iv",VaultService.randomBase64(12),"ciphertext",VaultService.randomBase64(80));
        Map<String,Object> foreignEntry = Map.of("id",foreignId,"iv",VaultService.randomBase64(12),"ciphertext",VaultService.randomBase64(80));
        String batch = json.writeValueAsString(Map.of("entries",List.of(ownEntry)));
        mvc.perform(post("/api/entries/import").contentType(MediaType.APPLICATION_JSON).content(batch)).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/entries/import").header("Authorization","Bearer "+alice)
            .contentType(MediaType.APPLICATION_JSON).content(json.writeValueAsString(Map.of("entries",List.of(ownEntry,foreignEntry)))))
            .andExpect(status().isConflict());
        assertThat(db.queryForObject("SELECT count(*) FROM vault_entry WHERE id = ?",Integer.class,ownId)).isZero();
        for (int attempt = 0; attempt < 2; attempt++) {
            mvc.perform(post("/api/entries/import").header("Authorization","Bearer "+alice)
                .contentType(MediaType.APPLICATION_JSON).content(batch))
                .andExpect(status().isOk()).andExpect(jsonPath("$.added").value(attempt == 0 ? 1 : 0));
        }
        assertThat(db.queryForObject("SELECT ciphertext FROM vault_entry WHERE id = ?",String.class,ownId)).isEqualTo(ownEntry.get("ciphertext"));
        mvc.perform(post("/api/entries/import").header("Authorization","Bearer "+alice)
            .contentType(MediaType.APPLICATION_JSON).content("{\"entries\":[{\"id\":\""+newId+"\",\"iv\":\"bad\",\"ciphertext\":\"bad\"}]}"))
            .andExpect(status().isBadRequest());
        mvc.perform(post("/api/entries/import").header("Authorization","Bearer "+alice)
            .contentType(MediaType.APPLICATION_JSON).content("{\"entries\":[null]}"))
            .andExpect(status().isBadRequest());
        UUID owner = db.queryForObject("SELECT id FROM vault_user WHERE email = ?",UUID.class,aliceEmail);
        var entry = new VaultService.ImportedEntry(newId,VaultService.randomBase64(12),VaultService.randomBase64(80));
        try (var workers = Executors.newFixedThreadPool(2)) {
            var first = workers.submit(() -> service.importEntries(owner,List.of(entry)));
            var second = workers.submit(() -> service.importEntries(owner,List.of(entry)));
            assertThat(first.get() + second.get()).isEqualTo(1);
        }
    }
}
