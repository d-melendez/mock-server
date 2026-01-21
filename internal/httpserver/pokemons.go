package httpserver

import (
	"log"
	"net/http"
)

type pokemonsResponse struct {
	Pokemons []pokemon `json:"pokemons"`
}

type pokemon struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

func (a *App) listPokemons(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "only GET is allowed")
		return
	}

	log.Println("------ listPokemons ------", r.Header.Get(("id")))

	writeJSON(w, http.StatusOK, pokemonsResponse{
		Pokemons: []pokemon{
			{Name: "pikachu", Type: "electric"},
			{Name: "bulbasaur", Type: "grass"},
			{Name: "charmander", Type: "fire"},
		},
	})
}
