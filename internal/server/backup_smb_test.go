package server

import "testing"

// Une réponse SMB mal formée fait planter la bibliothèque : la sauvegarde échoue, le serveur continue.
func TestSMBListPanic(t *testing.T) {
	if list, err := (smbDest{}).List(); err == nil || list != nil { // sans partage, la bibliothèque plante de la même façon
		t.Error(list, err)
	}
}
