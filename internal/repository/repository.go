package repository

import (
	"encoding/json"
	"fmt"
	"myfirewall/pkg/models"
	"os"
	"sync"
	"time"
)

type Repository interface {
	Add(rule models.Rule) error
	Delete(id string) error
	Get(id string) (models.Rule, error)
	GetAll() ([]models.Rule, error)
	Update(rule models.Rule) error
	Save() error
	Load() error
}

type repository struct {
	rules map[string]models.Rule
	mu    sync.RWMutex
	file  string
}

func NewRepository(filePath string) Repository {
	return &repository{
		rules: make(map[string]models.Rule),
		file:  filePath,
	}
}

func (r *repository) Add(rule models.Rule) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if rule.ID == "" {
		rule.ID = fmt.Sprintf("rule-%d", time.Now().UnixNano())
	}
	rule.CreatedAt = time.Now()

	r.rules[rule.ID] = rule
	return r.Save()
}

func (r *repository) Delete(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.rules[id]; !exists {
		return fmt.Errorf("rule %s not found", id)
	}

	delete(r.rules, id)
	return r.Save()
}

func (r *repository) Get(id string) (models.Rule, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	rule, exists := r.rules[id]
	if !exists {
		return models.Rule{}, fmt.Errorf("rule %s not found", id)
	}

	return rule, nil
}

func (r *repository) GetAll() ([]models.Rule, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	rules := make([]models.Rule, 0, len(r.rules))
	for _, rule := range r.rules {
		rules = append(rules, rule)
	}
	return rules, nil
}

func (r *repository) Update(rule models.Rule) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.rules[rule.ID]; !exists {
		return fmt.Errorf("rule %s not found", rule.ID)
	}

	r.rules[rule.ID] = rule
	return r.Save()
}

func (r *repository) Save() error {
	data, err := json.MarshalIndent(r.rules, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(r.file, data, 0644)
}

func (r *repository) Load() error {
	data, err := os.ReadFile(r.file)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	return json.Unmarshal(data, &r.rules)
}
