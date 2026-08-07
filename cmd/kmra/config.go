package main

import (
	"fmt"
	"os"

	"github.com/bhuvan-somisetty/kmra/internal/config"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Display effective configuration or generate a sample .kmra.yaml",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := config.LoadConfig(cfgFile)
		if err != nil {
			return err
		}

		fmt.Println("# Effective kmra Scanner Configuration:")
		data, err := yaml.Marshal(cfg)
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	},
}

var initConfigCmd = &cobra.Command{
	Use:   "init",
	Short: "Generate default .kmra.yaml configuration file in current directory",
	RunE: func(cmd *cobra.Command, args []string) error {
		if _, err := os.Stat(".kmra.yaml"); err == nil {
			return fmt.Errorf(".kmra.yaml already exists in current directory")
		}

		defaultCfg := config.DefaultConfig()
		data, err := yaml.Marshal(defaultCfg)
		if err != nil {
			return err
		}

		err = os.WriteFile(".kmra.yaml", data, 0644)
		if err != nil {
			return fmt.Errorf("failed creating .kmra.yaml: %w", err)
		}

		fmt.Println("Successfully created .kmra.yaml configuration file.")
		return nil
	},
}

func init() {
	configCmd.AddCommand(initConfigCmd)
	RootCmd.AddCommand(configCmd)
}
