package sensor

import (
	"context"
	"net"
	"sync"
	"time"
)

// DefaultAIServices maps AI and LLM API domains to a readable name. A
// program that Mamochi has not seen talking to one of these is reported.
var DefaultAIServices = map[string]string{
	"api.openai.com":                    "OpenAI API",
	"api.anthropic.com":                 "Anthropic API",
	"generativelanguage.googleapis.com": "Google Gemini API",
	"api.mistral.ai":                    "Mistral API",
	"api.groq.com":                      "Groq API",
	"openrouter.ai":                     "OpenRouter",
	"api.together.xyz":                  "Together AI",
	"api.deepseek.com":                  "DeepSeek API",
	"api.x.ai":                          "xAI API",
	"api.cohere.com":                    "Cohere API",
	"api.fireworks.ai":                  "Fireworks AI",
	"api.replicate.com":                 "Replicate",
	"api-inference.huggingface.co":      "Hugging Face Inference",
	"api.perplexity.ai":                 "Perplexity API",
}

// ResolveAIServices looks up the current addresses of the given domains and
// returns ip -> service name. Lookups that fail or time out are skipped.
func ResolveAIServices(services map[string]string) map[string]string {
	if services == nil {
		services = DefaultAIServices
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	out := map[string]string{}
	for domain, name := range services {
		wg.Add(1)
		go func(domain, name string) {
			defer wg.Done()
			addrs, err := net.DefaultResolver.LookupHost(ctx, domain)
			if err != nil {
				return
			}
			mu.Lock()
			for _, a := range addrs {
				out[a] = name
			}
			mu.Unlock()
		}(domain, name)
	}
	wg.Wait()
	return out
}
